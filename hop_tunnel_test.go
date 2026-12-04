package main

import (
	"bytes"
	"context"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/chacha20poly1305"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHopLocalTCPForwarding(t *testing.T)  { testHopForwarding(t, false, false) }
func TestPoolWith70msRTT(t *testing.T)        { testHopForwarding(t, true, false) }
func TestPoolWithLostRevocation(t *testing.T) { testHopForwarding(t, true, true) }
func testHopForwarding(t *testing.T, delayed, loseControls bool) {
	traceDir := t.TempDir()
	t.Setenv("QLOGDIR", traceDir)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(root, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{4, 5, 6}
	if err := os.WriteFile(filepath.Join(root, "client", "obfs.key"), key[:], 0600); err != nil {
		t.Fatal(err)
	}
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	upstream := make(chan error, 1)
	go func() {
		c, e := target.Accept()
		if e != nil {
			upstream <- e
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		_, e = io.WriteString(c, "SSH-2.0-Test\r\n")
		if e == nil {
			_, e = io.Copy(c, c)
		}
		upstream <- e
	}()
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var wire net.PacketConn = raw
	if delayed {
		wire = delayedPacketConn{raw, 70 * time.Millisecond}
	}
	var controlLoss *lossyControlConn
	if loseControls {
		a, _ := chacha20poly1305.NewX(key[:])
		controlLoss = &lossyControlConn{PacketConn: wire, aead: a, requests: make(map[string]bool), replies: make(map[string]bool)}
		wire = controlLoss
	}
	capper := &perPortCap{PacketConn: wire, bytes: make(map[string]int)}
	pc, err := newHopServer(capper, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadTLS(filepath.Join(root, "server"), "")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(pc, cfg, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	server := make(chan error, 1)
	go func() { server <- acceptSessions(ctx, listener, target.Addr().String()) }()
	defer func() {
		cancel()
		listener.Close()
		if e := <-server; e != nil {
			t.Error(e)
		}
	}()
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	bridge := make(chan error, 1)
	go func() {
		c, e := local.Accept()
		if e != nil {
			bridge <- e
			return
		}
		defer c.Close()
		bridge <- handleHopLocal(ctx, c.(*net.TCPConn), raw.LocalAddr().String(), filepath.Join(root, "client"), "")
	}()
	c, err := net.Dial("tcp4", local.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	banner := make([]byte, len("SSH-2.0-Test\r\n"))
	if _, err = io.ReadFull(c, banner); err != nil {
		t.Fatal(err)
	}
	if string(banner) != "SSH-2.0-Test\r\n" {
		t.Fatal("wrong server-first banner")
	}
	size := 512 * 1024
	if delayed {
		size = 4 * 1024 * 1024
	}
	started := time.Now()
	payload := measurePayload(size)
	writer := make(chan error, 1)
	go func() {
		_, e := c.Write(payload[:len(payload)/2])
		if e == nil {
			time.Sleep(150 * time.Millisecond)
			_, e = c.Write(payload[len(payload)/2:])
		}
		if e == nil {
			e = c.(*net.TCPConn).CloseWrite()
		}
		writer <- e
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if delayed {
		t.Logf("4 MiB round-trip under per-port cap and 70ms downstream delay: %v, %.2f MiB/s", time.Since(started), float64(size)/(1<<20)/time.Since(started).Seconds())
	}
	capper.mu.Lock()
	for addr, n := range capper.bytes {
		if n > 16384 {
			t.Errorf("tuple exceeded cutoff: %s %d", addr, n)
		}
	}
	capper.mu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch, got %d bytes", len(got))
	}
	if controlLoss != nil {
		controlLoss.mu.Lock()
		droppedRequests, droppedReplies := len(controlLoss.requests), len(controlLoss.replies)
		controlLoss.mu.Unlock()
		if droppedRequests == 0 || droppedReplies == 0 {
			t.Fatal("control loss was not exercised")
		}
		t.Logf("dropped first revoke on %d tuples and ACK on %d tuples", droppedRequests, droppedReplies)
	}
	if e := <-writer; e != nil {
		t.Fatal(e)
	}
	if e := <-upstream; e != nil {
		t.Fatal(e)
	}
	if e := <-bridge; e != nil {
		t.Fatal(e)
	}
	traces, err := filepath.Glob(filepath.Join(traceDir, "*_client.sqlog"))
	if err != nil || len(traces) != 1 {
		t.Fatalf("expected one client qlog, got %v: %v", traces, err)
	}
	trace, err := os.ReadFile(traces[0])
	if err != nil || !bytes.Contains(trace, []byte("transport:packet_received")) {
		t.Fatalf("missing packet events in the client qlog: %v", err)
	}
}
