package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHopAuthenticationAndReplay(t *testing.T) {
	key := [32]byte{1, 2, 3}
	a, _ := chacha20poly1305.NewX(key[:])
	id := [16]byte{4, 5, 6}
	packet, err := sealHop(a, id, 1, 0, []byte("payload"), hopClientAD)
	if err != nil {
		t.Fatal(err)
	}
	gotID, seq, kind, data, err := openHop(a, packet, hopClientAD)
	if err != nil || gotID != id || seq != 1 || kind != 0 || !bytes.Equal(data, []byte("payload")) {
		t.Fatal("valid envelope rejected")
	}
	if _, _, _, _, err := openHop(a, packet, hopServerAD); err == nil {
		t.Fatal("reflected packet accepted")
	}
	packet[len(packet)-1] ^= 1
	if _, _, _, _, err := openHop(a, packet, hopClientAD); err == nil {
		t.Fatal("modified packet accepted")
	}
	var window replayWindow
	for _, seq := range []uint64{1, 3, 2, 67} {
		if !window.accept(seq) {
			t.Fatal("valid reordered sequence rejected", seq)
		}
	}
	for _, seq := range []uint64{0, 1, 2, 3, 67} {
		if window.accept(seq) {
			t.Fatal("replay accepted", seq)
		}
	}
}

// Model a filter that silently drops all further traffic for a source tuple
// after 16 KiB, counting both directions. It does not inspect packet contents.
type perPortCap struct {
	net.PacketConn
	mu    sync.Mutex
	bytes map[string]int
}

func (c *perPortCap) allow(addr net.Addr, n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bytes[addr.String()] += n
	return c.bytes[addr.String()] <= 16384
}
func (c *perPortCap) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, e := c.PacketConn.ReadFrom(p)
		if e != nil {
			return n, a, e
		}
		if c.allow(a, n) {
			return n, a, nil
		}
	}
}
func (c *perPortCap) WriteTo(p []byte, a net.Addr) (int, error) {
	if !c.allow(a, len(p)) {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, a)
}
func (c *perPortCap) SetReadBuffer(n int) error {
	return c.PacketConn.(interface{ SetReadBuffer(int) error }).SetReadBuffer(n)
}
func (c *perPortCap) SetWriteBuffer(n int) error {
	return c.PacketConn.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(n)
}

func TestHopBypassesSimulatedPerPortCap(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(root, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{8, 9, 10}
	if err := os.WriteFile(filepath.Join(root, "client", "obfs.key"), key[:], 0600); err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"quic-hop-fixed", "quic-hop"} {
		for _, direction := range []string{"up", "down"} {
			t.Run(transport+"/"+direction, func(t *testing.T) {
				limit := 3 * time.Second
				if transport == "quic-hop" {
					limit = 8 * time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), limit)
				defer cancel()
				raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				capper := &perPortCap{PacketConn: raw, bytes: make(map[string]int)}
				server, err := newHopServer(capper, key)
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := loadTLS(filepath.Join(root, "server"), "")
				if err != nil {
					t.Fatal(err)
				}
				cfg.NextProtos = []string{"translator-measure/1"}
				listener, err := quic.Listen(server, cfg, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				var accepts atomic.Int32
				done := make(chan struct{})
				go func() {
					defer close(done)
					c, e := listener.Accept(ctx)
					if e != nil {
						return
					}
					accepts.Add(1)
					defer c.CloseWithError(0, "")
					s, e := c.AcceptStream(ctx)
					if e != nil {
						return
					}
					s.SetDeadline(time.Now().Add(limit))
					_ = receiveMeasure(ctx, s, c.RemoteAddr().String(), func() *hopStats { return server.statsFor(c.RemoteAddr()) })
					s.Close()
					select {
					case <-c.Context().Done():
					case <-ctx.Done():
					}
				}()
				out := filepath.Join(t.TempDir(), "result.jsonl")
				request := measureRequest{ID: direction, Direction: direction, Bytes: 1048576, Chunk: 1024}
				err = runMeasurement(ctx, raw.LocalAddr().String(), filepath.Join(root, "client"), transport, "", out, request)
				if transport == "quic-hop-fixed" {
					if err == nil {
						t.Fatal("negative control unexpectedly passed filter")
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					f, e := os.Open(out)
					if e != nil {
						t.Fatal(e)
					}
					var result measureResult
					e = json.NewDecoder(f).Decode(&result)
					f.Close()
					if e != nil {
						t.Fatal(e)
					}
					if result.Server.Hop == nil || result.Server.Hop.Rotations < 2 {
						t.Fatal("server did not confirm multiple source ports")
					}
				}
				if accepts.Load() != 1 {
					t.Fatal("expected exactly one authenticated QUIC connection", accepts.Load())
				}
				cancel()
				listener.Close()
				raw.Close()
				<-done
			})
		}
	}
}
