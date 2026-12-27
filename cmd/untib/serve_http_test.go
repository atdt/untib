package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/atdt/untib/internal/tib"
)

func TestServeHTTP(t *testing.T) {
	arch, err := tib.Open(filepath.Join(fixturesDir(t), "windows-gpt-disk.tib"))
	if err != nil {
		t.Fatal(err)
	}
	defer arch.Close()
	snap, err := arch.OpenSnapshot(t.Context(), tib.SnapshotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	disk, err := snap.(tib.DiskSnapshot).OpenDisk(tib.DiskOptions{Partition: 1})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const urlPath = "/testtoken/disk.img"
	baseURL := "http://" + ln.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var logMu sync.Mutex
	var logs []string
	done := make(chan error, 1)
	go func() {
		done <- serveHTTP(ctx, ln, urlPath, disk, disk.Size(), func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		})
	}()

	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	// HEAD reports size, Accept-Ranges, and application/octet-stream.
	resp, err := client.Head(baseURL + urlPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK ||
		resp.ContentLength != disk.Size() ||
		resp.Header.Get("Accept-Ranges") != "bytes" ||
		resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("HEAD: status=%d len=%d ranges=%q ct=%q",
			resp.StatusCode, resp.ContentLength, resp.Header.Get("Accept-Ranges"), resp.Header.Get("Content-Type"))
	}

	// Single-range GETs match Disk.ReadAt byte-for-byte.
	for _, r := range [][2]int64{
		{0, 511},
		{4096, 8191},
		{disk.Size() - 512, disk.Size() - 1},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+urlPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", r[0], r[1]))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, r[1]-r[0]+1)
		if _, err := disk.ReadAt(want, r[0]); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(got, want) {
			t.Fatalf("range %d-%d: status=%d len=%d (want %d)", r[0], r[1], resp.StatusCode, len(got), len(want))
		}
	}

	// Multi-range GET returns 206 multipart/byteranges.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+urlPath, nil)
	req.Header.Set("Range", "bytes=0-15, 512-527")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || !strings.HasPrefix(resp.Header.Get("Content-Type"), "multipart/byteranges") {
		t.Fatalf("multi-range: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Out-of-bounds range returns 416.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+urlPath, nil)
	req.Header.Set("Range", "bytes="+strconv.FormatInt(disk.Size(), 10)+"-")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("out-of-bounds range: status=%d, want 416", resp.StatusCode)
	}

	// Wrong path returns 404; POST returns 405 with Allow header.
	resp, err = client.Get(baseURL + "/wrong/disk.img")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong path: status=%d, want 404", resp.StatusCode)
	}

	resp, err = client.Post(baseURL+urlPath, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST: status=%d allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serveHTTP shutdown: %v", err)
	}
	if len(logs) != 0 {
		t.Errorf("unexpected read error logs: %q", logs)
	}
}

type failingReaderAt struct{ err error }

func (f failingReaderAt) ReadAt([]byte, int64) (int, error) { return 0, f.err }

func TestServeHTTPLogsReadErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const urlPath = "/err/disk.img"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var logMu sync.Mutex
	var logs []string
	done := make(chan error, 1)
	go func() {
		done <- serveHTTP(ctx, ln, urlPath, failingReaderAt{errors.New("boom")}, 4096, func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		})
	}()

	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://" + ln.Addr().String() + urlPath)
	if err == nil {
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serveHTTP shutdown: %v", err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if len(logs) == 0 || !strings.Contains(logs[0], "boom") {
		t.Fatalf("expected logged read error, got %q", logs)
	}
}
