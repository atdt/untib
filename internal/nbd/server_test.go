package nbd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type testClient struct {
	t    *testing.T
	conn net.Conn
}

func dialTestServer(t *testing.T, e Export) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, e, nil)
	}()
	stop := func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve returned error: %v", err)
		}
	}
	return ln.Addr().String(), stop
}

func newTestClient(t *testing.T, addr string) *testClient {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &testClient{t: t, conn: conn}
}

func (c *testClient) readGreeting(flags uint32) {
	c.t.Helper()
	var g [18]byte
	if _, err := io.ReadFull(c.conn, g[:]); err != nil {
		c.t.Fatal(err)
	}
	if binary.BigEndian.Uint64(g[0:8]) != magicOld || binary.BigEndian.Uint64(g[8:16]) != magicOpt {
		c.t.Fatalf("bad greeting magic: %x", g[:16])
	}
	if binary.BigEndian.Uint16(g[16:18]) != flagFixedNew|flagNoZeroes {
		c.t.Fatalf("unexpected handshake flags: 0x%x", binary.BigEndian.Uint16(g[16:18]))
	}
	var cf [4]byte
	binary.BigEndian.PutUint32(cf[:], flags)
	if _, err := c.conn.Write(cf[:]); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) sendOpt(opt uint32, payload []byte) {
	c.t.Helper()
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], magicOpt)
	binary.BigEndian.PutUint32(hdr[8:12], opt)
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	if _, err := c.conn.Write(hdr[:]); err != nil {
		c.t.Fatal(err)
	}
	if len(payload) > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *testClient) readOptReply() (opt, typ uint32, payload []byte) {
	c.t.Helper()
	var hdr [20]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		c.t.Fatal(err)
	}
	if binary.BigEndian.Uint64(hdr[0:8]) != magicOptReply {
		c.t.Fatalf("bad opt reply magic: %x", hdr[0:8])
	}
	opt = binary.BigEndian.Uint32(hdr[8:12])
	typ = binary.BigEndian.Uint32(hdr[12:16])
	n := binary.BigEndian.Uint32(hdr[16:20])
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(c.conn, payload); err != nil {
			c.t.Fatal(err)
		}
	}
	return opt, typ, payload
}

func encodeGoPayload(name string, reqs ...uint16) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(reqs)))
	for _, r := range reqs {
		b = binary.BigEndian.AppendUint16(b, r)
	}
	return b
}

func (c *testClient) handshake() {
	c.t.Helper()
	c.readGreeting(flagCFixedNew | flagCNoZeroes)
	c.sendOpt(optGo, encodeGoPayload(""))
	if opt, typ, _ := c.readOptReply(); opt != optGo || typ != repInfo {
		c.t.Fatalf("OPT_GO info reply = (%d, %d), want (%d, %d)", opt, typ, optGo, repInfo)
	}
	if opt, typ, _ := c.readOptReply(); opt != optGo || typ != repAck {
		c.t.Fatalf("OPT_GO ack reply = (%d, %d), want (%d, %d)", opt, typ, optGo, repAck)
	}
}

func (c *testClient) sendCmd(cmd uint16, cookie, off uint64, length uint32) {
	c.t.Helper()
	var req [28]byte
	binary.BigEndian.PutUint32(req[0:4], magicRequest)
	binary.BigEndian.PutUint16(req[6:8], cmd)
	binary.BigEndian.PutUint64(req[8:16], cookie)
	binary.BigEndian.PutUint64(req[16:24], off)
	binary.BigEndian.PutUint32(req[24:28], length)
	if _, err := c.conn.Write(req[:]); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) readReply(dataLen uint32) (errCode uint32, cookie uint64, data []byte) {
	c.t.Helper()
	var hdr [16]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		c.t.Fatal(err)
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != magicReply {
		c.t.Fatalf("bad reply magic: %x", hdr[0:4])
	}
	errCode = binary.BigEndian.Uint32(hdr[4:8])
	cookie = binary.BigEndian.Uint64(hdr[8:16])
	if errCode == 0 && dataLen > 0 {
		data = make([]byte, dataLen)
		if _, err := io.ReadFull(c.conn, data); err != nil {
			c.t.Fatal(err)
		}
	}
	return errCode, cookie, data
}

func TestHandshakeOptionsAndReads(t *testing.T) {
	backing := make([]byte, 8192)
	for i := range backing {
		backing[i] = byte((i*37 + 11) & 0xFF)
	}
	addr, stop := dialTestServer(t, bytes.NewReader(backing))
	defer stop()

	// 1. OPT_INFO, unknown option -> ERR_UNSUP, OPT_GO, READ, out-of-bounds -> EINVAL, DISC.
	cl := newTestClient(t, addr)
	cl.readGreeting(flagCFixedNew | flagCNoZeroes)

	// Unknown option (e.g. OPT_LIST = 3) returns ERR_UNSUP.
	cl.sendOpt(3, nil)
	if opt, typ, _ := cl.readOptReply(); opt != 3 || typ != repErrUnsup {
		t.Fatalf("unknown opt reply = (%d, 0x%x), want (3, 0x%x)", opt, typ, repErrUnsup)
	}

	// OPT_INFO returns NBD_INFO_EXPORT + ACK without entering transmission.
	cl.sendOpt(optInfo, encodeGoPayload("ignored"))
	opt, typ, info := cl.readOptReply()
	if opt != optInfo || typ != repInfo || len(info) != 12 {
		t.Fatalf("OPT_INFO info reply = (%d, %d, len=%d)", opt, typ, len(info))
	}
	if binary.BigEndian.Uint16(info[0:2]) != infoExport ||
		binary.BigEndian.Uint64(info[2:10]) != uint64(len(backing)) ||
		binary.BigEndian.Uint16(info[10:12]) != flagHasFlags|flagReadOnly|flagCanMultiCon {
		t.Fatalf("unexpected INFO_EXPORT payload: %x", info)
	}
	if opt, typ, _ := cl.readOptReply(); opt != optInfo || typ != repAck {
		t.Fatalf("OPT_INFO ack = (%d, %d)", opt, typ)
	}

	// Malformed OPT_GO returns ERR_INVALID and keeps connection open.
	cl.sendOpt(optGo, []byte{0, 0})
	if _, typ, _ := cl.readOptReply(); typ != repErrInvalid {
		t.Fatalf("malformed OPT_GO reply = 0x%x, want 0x%x", typ, repErrInvalid)
	}

	// Valid OPT_GO enters transmission.
	cl.sendOpt(optGo, encodeGoPayload(""))
	if _, typ, _ := cl.readOptReply(); typ != repInfo {
		t.Fatalf("OPT_GO info typ = %d", typ)
	}
	if _, typ, _ := cl.readOptReply(); typ != repAck {
		t.Fatalf("OPT_GO ack typ = %d", typ)
	}

	// Unaligned read, tail read, and zero-length read.
	for _, tc := range []struct {
		off    uint64
		length uint32
	}{
		{0, 512},
		{137, 4099},
		{uint64(len(backing) - 17), 17},
		{100, 0},
	} {
		cl.sendCmd(cmdRead, 0xCAFE+tc.off, tc.off, tc.length)
		ec, cookie, data := cl.readReply(tc.length)
		if ec != 0 || cookie != 0xCAFE+tc.off {
			t.Fatalf("READ(%d, %d): err=%d cookie=%x", tc.off, tc.length, ec, cookie)
		}
		if !bytes.Equal(data, backing[tc.off:tc.off+uint64(tc.length)]) {
			t.Fatalf("READ(%d, %d): data mismatch", tc.off, tc.length)
		}
	}

	// Out-of-bounds read returns EINVAL and keeps the connection alive.
	cl.sendCmd(cmdRead, 42, uint64(len(backing)-10), 20)
	if ec, cookie, _ := cl.readReply(0); ec != errInvalid || cookie != 42 {
		t.Fatalf("OOB READ = (%d, %d), want (%d, 42)", ec, cookie, errInvalid)
	}
	cl.sendCmd(cmdRead, 43, 0, 16)
	if ec, cookie, data := cl.readReply(16); ec != 0 || cookie != 43 || !bytes.Equal(data, backing[:16]) {
		t.Fatalf("post-OOB READ failed: ec=%d cookie=%d", ec, cookie)
	}

	cl.sendCmd(cmdDisc, 0, 0, 0)
	var b [1]byte
	if _, err := cl.conn.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after DISC, got %v", err)
	}

	// 2. OPT_ABORT closes cleanly after ACK.
	clAbort := newTestClient(t, addr)
	clAbort.readGreeting(flagCFixedNew | flagCNoZeroes)
	clAbort.sendOpt(optAbort, nil)
	if _, typ, _ := clAbort.readOptReply(); typ != repAck {
		t.Fatalf("OPT_ABORT reply = %d, want ACK", typ)
	}
	if _, err := clAbort.conn.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after OPT_ABORT, got %v", err)
	}

	// 3. OPT_EXPORT_NAME (with and without NO_ZEROES).
	for _, noZ := range []bool{false, true} {
		clExp := newTestClient(t, addr)
		flags := flagCFixedNew
		if noZ {
			flags |= flagCNoZeroes
		}
		clExp.readGreeting(flags)
		clExp.sendOpt(optExportName, nil)
		respLen := 10
		if !noZ {
			respLen += 124
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(clExp.conn, resp); err != nil {
			t.Fatalf("OPT_EXPORT_NAME(noZ=%v): %v", noZ, err)
		}
		if binary.BigEndian.Uint64(resp[0:8]) != uint64(len(backing)) {
			t.Fatalf("OPT_EXPORT_NAME size mismatch")
		}
		clExp.sendCmd(cmdRead, 7, 500, 64)
		ec, _, data := clExp.readReply(64)
		if ec != 0 || !bytes.Equal(data, backing[500:564]) {
			t.Fatalf("OPT_EXPORT_NAME read failed: ec=%d", ec)
		}
		clExp.sendCmd(cmdDisc, 0, 0, 0)
	}
}

func TestUnexpectedCommandDisconnects(t *testing.T) {
	addr, stop := dialTestServer(t, bytes.NewReader(make([]byte, 4096)))
	defer stop()

	cl := newTestClient(t, addr)
	cl.handshake()

	// Send NBD_CMD_WRITE (1) on a read-only export; server must close connection.
	cl.sendCmd(1, 99, 0, 4)
	var b [1]byte
	if _, err := cl.conn.Read(b[:]); err == nil {
		t.Fatal("expected disconnect on unexpected WRITE command")
	}
}

func TestMultiConnectionAndCancel(t *testing.T) {
	backing := make([]byte, 16384)
	for i := range backing {
		backing[i] = byte(i)
	}
	addr, stop := dialTestServer(t, bytes.NewReader(backing))

	var wg sync.WaitGroup
	for id := range 4 {
		wg.Go(func() {
			cl := newTestClient(t, addr)
			cl.handshake()
			for step := range 10 {
				off := uint64((id*1024 + step*137) % (len(backing) - 256))
				cl.sendCmd(cmdRead, uint64(step), off, 256)
				ec, _, data := cl.readReply(256)
				if ec != 0 || !bytes.Equal(data, backing[off:off+256]) {
					t.Errorf("client %d step %d failed: ec=%d", id, step, ec)
					return
				}
			}
			cl.sendCmd(cmdDisc, 0, 0, 0)
		})
	}
	wg.Wait()

	// Leave an idle client connected while cancelling Serve; stop() verifies
	// Serve closes active connections and returns cleanly without hanging.
	idle := newTestClient(t, addr)
	idle.handshake()
	stop()
}

type errReaderAt struct{}

func (errReaderAt) ReadAt([]byte, int64) (int, error) { return 0, errors.New("boom") }
func (errReaderAt) Size() int64                       { return 4096 }

func TestReadIOError(t *testing.T) {
	addr, stop := dialTestServer(t, errReaderAt{})
	defer stop()

	cl := newTestClient(t, addr)
	cl.handshake()

	cl.sendCmd(cmdRead, 5, 0, 512)
	if ec, cookie, _ := cl.readReply(0); ec != errIO || cookie != 5 {
		t.Fatalf("IO error reply = (%d, %d), want (%d, 5)", ec, cookie, errIO)
	}
}

func TestAcceptErrorPropagatesAndClosesActiveConns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), ln, bytes.NewReader(make([]byte, 4096)), nil)
	}()

	// Open an active connection, then close the listener without cancelling ctx.
	cl := newTestClient(t, ln.Addr().String())
	cl.handshake()

	_ = ln.Close()
	if err := <-done; err == nil {
		t.Fatal("expected non-nil error when listener fails without context cancellation")
	}
}

func TestServeLogging(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var logs []string
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, bytes.NewReader(make([]byte, 4096)), func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		})
	}()

	cl := newTestClient(t, ln.Addr().String())
	cl.handshake()
	cl.sendCmd(cmdRead, 1, 0, 1024)
	cl.readReply(1024)
	cl.sendCmd(cmdDisc, 0, 0, 0)
	var b [1]byte
	_, _ = cl.conn.Read(b[:])

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "connected") || !strings.Contains(joined, "disconnected") {
		t.Fatalf("unexpected logs:\n%s", joined)
	}
}

type gatedExport struct {
	data    []byte
	release chan struct{}
}

func (g *gatedExport) ReadAt(p []byte, off int64) (int, error) {
	if off == 0 {
		<-g.release
	}
	return copy(p, g.data[off:]), nil
}

func (g *gatedExport) Size() int64 { return int64(len(g.data)) }

func TestPipelinedReads(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("requires GOMAXPROCS >= 2")
	}
	data := make([]byte, 1024)
	for i := range data {
		data[i] = byte(i ^ (i >> 8))
	}
	exp := &gatedExport{data: data, release: make(chan struct{})}
	addr, stop := dialTestServer(t, exp)
	defer stop()
	release := sync.OnceFunc(func() { close(exp.release) })
	defer release()

	cl := newTestClient(t, addr)
	cl.handshake()

	// Send a blocked read, a fast read, and DISC without waiting between them.
	cl.sendCmd(cmdRead, 1, 0, 512)
	cl.sendCmd(cmdRead, 2, 512, 512)
	cl.sendCmd(cmdDisc, 0, 0, 0)

	// Cookie 2 must finish while cookie 1 is still blocked.
	ec, cookie, got := cl.readReply(512)
	if ec != 0 || cookie != 2 || !bytes.Equal(got, data[512:1024]) {
		t.Fatalf("first reply = (ec=%d, cookie=%d), want (0, 2)", ec, cookie)
	}
	release()

	// Cookie 1 must still be delivered before DISC closes the connection.
	ec, cookie, got = cl.readReply(512)
	if ec != 0 || cookie != 1 || !bytes.Equal(got, data[0:512]) {
		t.Fatalf("second reply = (ec=%d, cookie=%d), want (0, 1)", ec, cookie)
	}
	var b [1]byte
	if _, err := cl.conn.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after drained DISC, got %v", err)
	}
}
