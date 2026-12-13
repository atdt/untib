// Package nbd implements a minimal read-only Network Block Device (NBD) server
// speaking the fixed-newstyle protocol with simple replies.
package nbd

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const (
	magicOld        uint64 = 0x4e42444d41474943 // "NBDMAGIC"
	magicOpt        uint64 = 0x49484156454f5054 // "IHAVEOPT"
	magicOptReply   uint64 = 0x0003e889045565a9
	magicRequest    uint32 = 0x25609513
	magicReply      uint32 = 0x67446698
	flagFixedNew    uint16 = 1 << 0
	flagNoZeroes    uint16 = 1 << 1
	flagCFixedNew   uint32 = 1 << 0
	flagCNoZeroes   uint32 = 1 << 1
	flagHasFlags    uint16 = 1 << 0
	flagReadOnly    uint16 = 1 << 1
	flagCanMultiCon uint16 = 1 << 8

	optExportName uint32 = 1
	optAbort      uint32 = 2
	optInfo       uint32 = 6
	optGo         uint32 = 7

	repAck        uint32 = 1
	repInfo       uint32 = 3
	repErrUnsup   uint32 = (1 << 31) | 1
	repErrInvalid uint32 = (1 << 31) | 2

	infoExport uint16 = 0

	cmdRead uint16 = 0
	cmdDisc uint16 = 2

	errIO      uint32 = 5
	errInvalid uint32 = 22

	maxOptionBytes = 64 << 10
	maxReadBytes   = 32 << 20
)

// Export is the read-only random-access block device served by Serve.
type Export interface {
	io.ReaderAt
	Size() int64
}

// Serve accepts NBD client connections on ln and serves e read-only until ctx
// is cancelled or ln.Accept fails. It always closes active connections and
// waits for all handlers to exit before returning so the caller may safely
// close resources backing e immediately afterward. If logf is non-nil, Serve
// calls it (serialized across connections) for client connects, disconnects,
// and errors.
func Serve(ctx context.Context, ln net.Listener, e Export, logf func(format string, args ...any)) error {
	if e.Size() < 0 {
		return fmt.Errorf("nbd: negative export size %d", e.Size())
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stopLn := context.AfterFunc(serveCtx, func() { _ = ln.Close() })
	defer stopLn()

	var logMu sync.Mutex
	log := func(format string, args ...any) {
		if logf == nil {
			return
		}
		logMu.Lock()
		logf(format, args...)
		logMu.Unlock()
	}

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			cancel()
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Go(func() {
			defer conn.Close()
			stopConn := context.AfterFunc(serveCtx, func() { _ = conn.Close() })
			defer stopConn()
			handleConn(serveCtx, conn, e, log)
		})
	}
}

func handleConn(ctx context.Context, conn net.Conn, e Export, log func(string, ...any)) {
	addr := conn.RemoteAddr().String()
	log("client %s connected", addr)
	defer log("client %s disconnected", addr)

	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)

	ok, err := handshake(br, bw, uint64(e.Size()))
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, io.EOF) {
			log("client %s: handshake: %v", addr, err)
		}
		return
	}
	if !ok {
		return
	}
	serveTransmission(ctx, addr, br, bw, e, log)
}

func handshake(br *bufio.Reader, bw *bufio.Writer, size uint64) (bool, error) {
	var greet [18]byte
	binary.BigEndian.PutUint64(greet[0:8], magicOld)
	binary.BigEndian.PutUint64(greet[8:16], magicOpt)
	binary.BigEndian.PutUint16(greet[16:18], flagFixedNew|flagNoZeroes)
	if _, err := bw.Write(greet[:]); err != nil {
		return false, err
	}
	if err := bw.Flush(); err != nil {
		return false, err
	}

	var rawFlags [4]byte
	if _, err := io.ReadFull(br, rawFlags[:]); err != nil {
		return false, err
	}
	clientFlags := binary.BigEndian.Uint32(rawFlags[:])
	if clientFlags&flagCFixedNew == 0 || clientFlags&^(flagCFixedNew|flagCNoZeroes) != 0 {
		return false, errors.New("unsupported client flags")
	}
	noZeroes := clientFlags&flagCNoZeroes != 0
	txFlags := flagHasFlags | flagReadOnly | flagCanMultiCon

	for {
		var hdr [16]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return false, err
		}
		if binary.BigEndian.Uint64(hdr[0:8]) != magicOpt {
			return false, errors.New("bad option magic")
		}
		opt := binary.BigEndian.Uint32(hdr[8:12])
		optLen := binary.BigEndian.Uint32(hdr[12:16])
		if optLen > maxOptionBytes {
			return false, errors.New("option too large")
		}
		var data []byte
		if optLen > 0 {
			data = make([]byte, optLen)
			if _, err := io.ReadFull(br, data); err != nil {
				return false, err
			}
		}

		switch opt {
		case optExportName:
			var resp [10]byte
			binary.BigEndian.PutUint64(resp[0:8], size)
			binary.BigEndian.PutUint16(resp[8:10], txFlags)
			if _, err := bw.Write(resp[:]); err != nil {
				return false, err
			}
			if !noZeroes {
				var zeros [124]byte
				if _, err := bw.Write(zeros[:]); err != nil {
					return false, err
				}
			}
			return true, bw.Flush()

		case optInfo, optGo:
			if !validGoOption(data) {
				if err := writeOptReply(bw, opt, repErrInvalid, nil); err != nil {
					return false, err
				}
				continue
			}
			var info [12]byte
			binary.BigEndian.PutUint16(info[0:2], infoExport)
			binary.BigEndian.PutUint64(info[2:10], size)
			binary.BigEndian.PutUint16(info[10:12], txFlags)
			if err := writeOptReply(bw, opt, repInfo, info[:]); err != nil {
				return false, err
			}
			if err := writeOptReply(bw, opt, repAck, nil); err != nil {
				return false, err
			}
			if opt == optGo {
				return true, nil
			}

		case optAbort:
			_ = writeOptReply(bw, opt, repAck, nil)
			return false, nil

		default:
			if err := writeOptReply(bw, opt, repErrUnsup, nil); err != nil {
				return false, err
			}
		}
	}
}

func validGoOption(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	nameLen := binary.BigEndian.Uint32(data[0:4])
	if uint64(nameLen) > uint64(len(data)-6) {
		return false
	}
	reqCount := binary.BigEndian.Uint16(data[4+nameLen : 6+nameLen])
	return 6+uint64(nameLen)+2*uint64(reqCount) == uint64(len(data))
}

func writeOptReply(bw *bufio.Writer, opt, typ uint32, payload []byte) error {
	var hdr [20]byte
	binary.BigEndian.PutUint64(hdr[0:8], magicOptReply)
	binary.BigEndian.PutUint32(hdr[8:12], opt)
	binary.BigEndian.PutUint32(hdr[12:16], typ)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(payload)))
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := bw.Write(payload); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func serveTransmission(
	ctx context.Context,
	addr string,
	br *bufio.Reader,
	bw *bufio.Writer,
	e Export,
	log func(string, ...any),
) {
	size := uint64(e.Size())
	var buf []byte
	for {
		var req [28]byte
		if _, err := io.ReadFull(br, req[:]); err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) {
				log("client %s: read request: %v", addr, err)
			}
			return
		}
		if binary.BigEndian.Uint32(req[0:4]) != magicRequest {
			log("client %s: bad request magic 0x%x", addr, binary.BigEndian.Uint32(req[0:4]))
			return
		}
		cmdFlags := binary.BigEndian.Uint16(req[4:6])
		cmd := binary.BigEndian.Uint16(req[6:8])
		cookie := binary.BigEndian.Uint64(req[8:16])
		off := binary.BigEndian.Uint64(req[16:24])
		length := binary.BigEndian.Uint32(req[24:28])

		switch cmd {
		case cmdRead:
			if cmdFlags != 0 || length > maxReadBytes || off > size || uint64(length) > size-off {
				if err := writeSimpleReply(bw, errInvalid, cookie, nil); err != nil {
					return
				}
				continue
			}
			if cap(buf) < int(length) {
				buf = make([]byte, length)
			}
			data := buf[:length]
			if length > 0 {
				n, err := e.ReadAt(data, int64(off))
				if err != nil && !(errors.Is(err, io.EOF) && n == int(length)) {
					log("client %s: read at 0x%x (%d bytes): %v", addr, off, length, err)
					if err := writeSimpleReply(bw, errIO, cookie, nil); err != nil {
						return
					}
					continue
				}
			}
			if err := writeSimpleReply(bw, 0, cookie, data); err != nil {
				return
			}

		case cmdDisc:
			return

		default:
			log("client %s: unexpected command %d", addr, cmd)
			return
		}
	}
}

func writeSimpleReply(bw *bufio.Writer, errCode uint32, cookie uint64, data []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], magicReply)
	binary.BigEndian.PutUint32(hdr[4:8], errCode)
	binary.BigEndian.PutUint64(hdr[8:16], cookie)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := bw.Write(data); err != nil {
			return err
		}
	}
	return bw.Flush()
}
