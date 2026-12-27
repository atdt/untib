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
	"runtime"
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

	maxOptionBytes     = 64 << 10
	maxReadBytes       = 32 << 20
	maxConcurrentReads = 4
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

	sem := make(chan struct{}, min(max(1, runtime.GOMAXPROCS(0)), maxConcurrentReads))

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
			handleConn(serveCtx, conn, e, sem, log)
		})
	}
}

func handleConn(ctx context.Context, conn net.Conn, e Export, sem chan struct{}, log func(string, ...any)) {
	addr := conn.RemoteAddr().String()
	log("client %s connected", addr)
	defer log("client %s disconnected", addr)

	br := bufio.NewReader(conn)

	ok, err := handshake(br, conn, uint64(e.Size()))
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, io.EOF) {
			log("client %s: handshake: %v", addr, err)
		}
		return
	}
	if !ok {
		return
	}
	serveTransmission(ctx, addr, br, conn, e, sem, log)
}

func handshake(br *bufio.Reader, w io.Writer, size uint64) (bool, error) {
	var greet [18]byte
	binary.BigEndian.PutUint64(greet[0:8], magicOld)
	binary.BigEndian.PutUint64(greet[8:16], magicOpt)
	binary.BigEndian.PutUint16(greet[16:18], flagFixedNew|flagNoZeroes)
	if _, err := w.Write(greet[:]); err != nil {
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
			var resp [134]byte
			binary.BigEndian.PutUint64(resp[0:8], size)
			binary.BigEndian.PutUint16(resp[8:10], txFlags)
			n := len(resp)
			if noZeroes {
				n = 10
			}
			_, err := w.Write(resp[:n])
			return true, err

		case optInfo, optGo:
			if !validGoOption(data) {
				if err := writeOptReply(w, opt, repErrInvalid, nil); err != nil {
					return false, err
				}
				continue
			}
			var info [12]byte
			binary.BigEndian.PutUint16(info[0:2], infoExport)
			binary.BigEndian.PutUint64(info[2:10], size)
			binary.BigEndian.PutUint16(info[10:12], txFlags)
			if err := writeOptReply(w, opt, repInfo, info[:]); err != nil {
				return false, err
			}
			if err := writeOptReply(w, opt, repAck, nil); err != nil {
				return false, err
			}
			if opt == optGo {
				return true, nil
			}

		case optAbort:
			_ = writeOptReply(w, opt, repAck, nil)
			return false, nil

		default:
			if err := writeOptReply(w, opt, repErrUnsup, nil); err != nil {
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

func writeMessage(w io.Writer, hdr, payload []byte) error {
	if len(payload) == 0 {
		_, err := w.Write(hdr)
		return err
	}
	bufs := net.Buffers{hdr, payload}
	_, err := bufs.WriteTo(w)
	return err
}

func writeOptReply(w io.Writer, opt, typ uint32, payload []byte) error {
	var hdr [20]byte
	binary.BigEndian.PutUint64(hdr[0:8], magicOptReply)
	binary.BigEndian.PutUint32(hdr[8:12], opt)
	binary.BigEndian.PutUint32(hdr[12:16], typ)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(payload)))
	return writeMessage(w, hdr[:], payload)
}

func serveTransmission(
	ctx context.Context,
	addr string,
	br *bufio.Reader,
	conn net.Conn,
	e Export,
	sem chan struct{},
	log func(string, ...any),
) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wmu sync.Mutex
	writeReply := func(errCode uint32, cookie uint64, data []byte) bool {
		wmu.Lock()
		defer wmu.Unlock()
		if connCtx.Err() != nil {
			return false
		}
		if err := writeSimpleReply(conn, errCode, cookie, data); err != nil {
			cancel()
			_ = conn.Close()
			return false
		}
		return true
	}

	var wg sync.WaitGroup
	defer wg.Wait()

	size := uint64(e.Size())
	for {
		var req [28]byte
		if _, err := io.ReadFull(br, req[:]); err != nil {
			if connCtx.Err() == nil && !errors.Is(err, io.EOF) {
				log("client %s: read request: %v", addr, err)
			}
			return
		}
		if magic := binary.BigEndian.Uint32(req[0:4]); magic != magicRequest {
			log("client %s: bad request magic 0x%x", addr, magic)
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
				if !writeReply(errInvalid, cookie, nil) {
					return
				}
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-connCtx.Done():
				return
			}
			wg.Go(func() {
				defer func() { <-sem }()
				var data []byte
				if length > 0 {
					data = make([]byte, length)
					n, err := e.ReadAt(data, int64(off))
					if err != nil && !(errors.Is(err, io.EOF) && n == int(length)) {
						log("client %s: read at 0x%x (%d bytes): %v", addr, off, length, err)
						writeReply(errIO, cookie, nil)
						return
					}
				}
				writeReply(0, cookie, data)
			})

		case cmdDisc:
			return

		default:
			log("client %s: unexpected command %d", addr, cmd)
			return
		}
	}
}

func writeSimpleReply(w io.Writer, errCode uint32, cookie uint64, data []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], magicReply)
	binary.BigEndian.PutUint32(hdr[4:8], errCode)
	binary.BigEndian.PutUint64(hdr[8:16], cookie)
	return writeMessage(w, hdr[:], data)
}
