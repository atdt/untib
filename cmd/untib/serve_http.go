package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

type loggingReaderAt struct {
	r    io.ReaderAt
	logf func(format string, args ...any)
}

func (l loggingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := l.r.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		l.logf("read at %d (%d bytes): %v", off, len(p), err)
	}
	return n, err
}

func serveHTTP(ctx context.Context, ln net.Listener, path string, r io.ReaderAt, size int64, logf func(string, ...any)) error {
	src := loggingReaderAt{r: r, logf: logf}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != path {
				http.NotFound(w, req)
				return
			}
			if req.Method != http.MethodGet && req.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeContent(w, req, "disk.img", time.Time{}, io.NewSectionReader(src, 0, size))
		}),
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				_ = srv.Close()
			}
		case <-done:
		}
	}()
	err := srv.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
