package main

import (
	"context"
	"fmt"
	"github.com/quic-go/quic-go"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type vpnActivityWriter struct {
	io.Writer
	touch func()
}

func (w vpnActivityWriter) Write(p []byte) (int, error) {
	n, e := w.Writer.Write(p)
	if n > 0 {
		w.touch()
	}
	return n, e
}

// A half-closed peer must not occupy a slot forever. The grace period is
// refreshed by real traffic, so a continuing upload/download is preserved.
func vpnDuplex(ctx context.Context, a, b io.ReadWriter, halfA, halfB func() error, abort func(), idle, halfIdle time.Duration) error {
	start := time.Now()
	var last atomic.Int64
	touch := func() { last.Store(time.Since(start).Nanoseconds()) }
	results := make(chan error, 2)
	var wg sync.WaitGroup
	copyOne := func(dst io.Writer, src io.Reader, half func() error) {
		defer wg.Done()
		_, err := io.Copy(vpnActivityWriter{dst, touch}, src)
		if err == nil {
			err = half()
		}
		results <- err
	}
	wg.Add(2)
	go copyOne(b, a, halfB)
	go copyOne(a, b, halfA)
	tick := time.NewTicker(min(time.Second, min(idle, halfIdle)/4))
	defer tick.Stop()
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	completed := 0
	halfClosed := false
	for {
		select {
		case err := <-results:
			completed++
			if err != nil {
				abort()
				wg.Wait()
				return err
			}
			if completed == 2 {
				wg.Wait()
				return nil
			}
			halfClosed = true
			touch()
		case <-ctx.Done():
			abort()
			wg.Wait()
			return ctx.Err()
		case <-tick.C:
			limit := idle
			if halfClosed {
				limit = halfIdle
			}
			if time.Since(start)-time.Duration(last.Load()) >= limit {
				abort()
				wg.Wait()
				return fmt.Errorf("VPN stream idle timeout (half_closed=%v)", halfClosed)
			}
		}
	}
}

type vpnCountedDownload struct {
	io.ReadWriter
	bytes *atomic.Uint64
}

func (c vpnCountedDownload) Write(p []byte) (int, error) {
	n, err := c.ReadWriter.Write(p)
	if n > 0 {
		c.bytes.Add(uint64(n))
	}
	return n, err
}
func relayVPN(ctx context.Context, tcp *net.TCPConn, stream *quic.Stream, downloaded ...*atomic.Uint64) error {
	var once sync.Once
	abort := func() { once.Do(func() { tcp.Close(); stream.CancelRead(1); stream.CancelWrite(1) }) }
	var local io.ReadWriter = tcp
	if len(downloaded) > 0 && downloaded[0] != nil {
		local = vpnCountedDownload{tcp, downloaded[0]}
	}
	var remote io.ReadWriter = stream
	if len(downloaded) > 1 && downloaded[1] != nil {
		remote = vpnCountedDownload{stream, downloaded[1]}
	}
	return vpnDuplex(ctx, local, remote, tcp.CloseWrite, stream.Close, abort, 2*time.Minute, 30*time.Second)
}
func forwardVPN(ctx context.Context, stream *quic.Stream, target string) error {
	raw, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		stream.Write([]byte{replyFailed})
		return err
	}
	tcp := raw.(*net.TCPConn)
	defer tcp.Close()
	if _, err = stream.Write([]byte{replyOK}); err != nil {
		return err
	}
	stream.SetDeadline(time.Time{})
	return relayVPN(ctx, tcp, stream)
}
