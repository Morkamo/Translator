package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestHealthFailureDoesNotResetProgressingDownloads(t *testing.T) {
	var w vpnHealthWatch
	w.healthy(100)
	if w.failed(100) {
		t.Fatal("single failure reset session")
	}
	if w.failed(101) || w.failures != 0 {
		t.Fatal("healthy user transfer reset by bad health stream")
	}
	if w.failed(101) || !w.failed(101) {
		t.Fatal("genuine no-progress outage not detected")
	}
	var count atomic.Uint64
	buf := &bytes.Buffer{}
	local := vpnCountedDownload{buf, &count}
	local.Write([]byte("real download"))
	if count.Load() != 13 {
		t.Fatal("download progress not counted")
	}
}

func TestFreshHealthAfterPartialFrameTimeoutKeepsQUICSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(root, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	tlsServer, err := loadTLS(filepath.Join(root, "server"), "")
	if err != nil {
		t.Fatal(err)
	}
	tlsServer.NextProtos = []string{vpnALPN}
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	listener, err := quic.Listen(raw, tlsServer, vpnConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, e := listener.Accept(ctx)
		if e != nil {
			return
		}
		broken := true
		for {
			s, e := conn.AcceptStream(ctx)
			if e != nil {
				return
			}
			var tag [1]byte
			if _, e = io.ReadFull(s, tag[:]); e != nil {
				return
			}
			if tag[0] == probeRequest && broken {
				broken = false
				go func() {
					s.Write([]byte{replyOK})
					body, e := readHealthFrame(s)
					if e != nil {
						return
					}
					// Return a valid header and only part of its body, then stall.
					s.Write(append([]byte{0, byte(len(body))}, body[:5]...))
					<-ctx.Done()
				}()
			} else if tag[0] == probeRequest {
				go serveVPNHealth(s)
			} else if tag[0] == connectRequest {
				go func() { defer s.Close(); s.Write([]byte{replyOK}); io.Copy(s, s) }()
			} else {
				return
			}
		}
	}()
	tlsClient, err := loadTLS(filepath.Join(root, "client"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tlsClient.NextProtos = []string{vpnALPN}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	conn, err := quic.Dial(ctx, pc, raw.LocalAddr(), tlsClient, vpnConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	p := &vpnPool{ctx: ctx, conn: conn}
	h1, err := p.freshHealth(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = probeVPNHealthTimeout(h1, 32, 100*time.Millisecond); err == nil {
		t.Fatal("partial frame incorrectly succeeded")
	}
	p.discardHealth(conn, h1)
	h2, err := p.freshHealth(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.discardHealth(conn, h2)
	if h1.StreamID() == h2.StreamID() {
		t.Fatal("failed frame stream reused")
	}
	if _, err = probeVPNHealthTimeout(h2, 32, time.Second); err != nil {
		t.Fatal("fresh health stream failed", err)
	}
	if p.conn != conn {
		t.Fatal("user QUIC session was replaced")
	}
	stream, err := beginVPN(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("keep user session"), 128)
	if _, err = stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	stream.Close()
	got, err := io.ReadAll(stream)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("user stream disrupted by health timeout", err)
	}
}

func TestRecoveryReserveAndLegacyPorts(t *testing.T) {
	c := &hopClientConn{steady: true, capacity: true, throughput: true, recovery: true}
	if c.reserveWidth() != 24 || c.buffered || c.downCeiling() != 10800 || c.pathLease() != 30*time.Second {
		t.Fatal("recovery altered wire budgets or enabled buffered mode")
	}
	if c.poolCanPrepare(0, 8) || !c.poolCanPrepare(0, 7) {
		t.Fatal("preparation pipeline changed")
	}
}
