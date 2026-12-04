package main

import (
	"bytes"
	"context"
	"github.com/quic-go/quic-go"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestVPNMultiplexParallelAndBulk(t *testing.T) { testVPNMultiplex(t, false) }
func TestVPNPathLeaseCycles(t *testing.T)          { testVPNMultiplex(t, true) }
func TestVPNSteadyIntegrity(t *testing.T)          { testVPNMultiplex(t, false, true) }
func TestVPNCapacityIntegrity(t *testing.T)        { testVPNMultiplex(t, false, true, true) }
func TestVPNThroughputIntegrity(t *testing.T)      { testVPNMultiplex(t, false, true, true, true) }
func TestVPNBufferedIntegrity(t *testing.T)        { testVPNMultiplex(t, false, true, true, true, true) }
func TestVPNRecoveryIntegrity(t *testing.T) {
	testVPNMultiplex(t, false, true, true, true, false, true)
}
func testVPNMultiplex(t *testing.T, long bool, options ...bool) {
	steady := len(options) > 0 && options[0]
	capacity := len(options) > 1 && options[1]
	throughput := len(options) > 2 && options[2]
	buffered := len(options) > 3 && options[3]
	recovery := len(options) > 4 && options[4]
	limit := 35 * time.Second
	if long {
		limit = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	root := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(root, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{17}
	for _, side := range []string{"client", "server"} {
		if err := os.WriteFile(filepath.Join(root, side, "obfs.key"), key[:], 0600); err != nil {
			t.Fatal(err)
		}
	}
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(limit - 5*time.Second)); io.Copy(c, c) }()
		}
	}()
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := newHopServer(&perPortCap{PacketConn: raw, bytes: make(map[string]int)}, key)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tlsCfg, _ := loadTLS(filepath.Join(root, "server"), "")
	tlsCfg.NextProtos = []string{vpnALPN}
	listener, err := quic.Listen(server, tlsCfg, vpnConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		c, e := listener.Accept(ctx)
		if e != nil {
			return
		}
		close(accepted)
		serveVPNConnection(ctx, c, target.Addr().String())
	}()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var pool *vpnPool
	observed := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		ports, e := openVPNPortQuarantine(filepath.Join(root, "ports.jsonl"), 3*time.Minute)
		if e != nil {
			done <- e
			close(observed)
			return
		}
		defer ports.Close()
		if steady {
			ports.enableSteady()
		}
		if throughput {
			ports.enableThroughput()
		}
		done <- runVPNListener(ctx, ln, raw.LocalAddr().String(), filepath.Join(root, "client"), "", func(p *vpnPool) {
			p.ports = ports
			p.steady = steady
			p.capacity = capacity
			p.throughput = throughput
			p.buffered = buffered
			p.recovery = recovery
			pool = p
			close(observed)
		})
	}()
	<-observed
	// Keep 96 sockets open at once; the old eight-connection implementation
	// would close at least half before they could transfer even one byte.
	count := 96
	if steady {
		count = 8
	}
	conns := make([]net.Conn, count)
	for i := range conns {
		c, e := net.Dial("tcp4", ln.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(limit - 5*time.Second))
		conns[i] = c
		defer c.Close()
	}
	var wg sync.WaitGroup
	errors := make(chan error, len(conns))
	for i, c := range conns {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			size := 32 << 10
			if long && i != 0 {
				size = 128 * 48
			}
			if i == 0 {
				size = 2 << 20
			}
			if steady {
				size = 2048
				if i == 0 {
					size = 16384
				}
			}
			if throughput {
				size = 64 << 10
			}
			payload := bytes.Repeat([]byte{byte(i + 1)}, size)
			write := make(chan error, 1)
			go func() {
				var e error
				if long && i != 0 {
					for offset := 0; offset < len(payload); offset += 128 {
						_, e = c.Write(payload[offset : offset+128])
						if e != nil {
							break
						}
						if offset+128 < len(payload) {
							time.Sleep(time.Second)
						}
					}
				} else {
					_, e = c.Write(payload)
				}
				if e == nil {
					e = c.(*net.TCPConn).CloseWrite()
				}
				write <- e
			}()
			got, e := io.ReadAll(c)
			if e == nil && !bytes.Equal(got, payload) {
				e = io.ErrUnexpectedEOF
			}
			if w := <-write; e == nil {
				e = w
			}
			errors <- e
		}(i, c)
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal(e)
		}
	}
	if pool.dials.Load() != 1 {
		t.Fatalf("expected one shared connection, got %d", pool.dials.Load())
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked")
	}
}
