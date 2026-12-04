package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// First sixteen tuples never receive one phase of the preparation ACK.
// Later tuples work, without changing the peer or reusing an old tuple.
type preparationLossConn struct {
	net.PacketConn
	aead   cipher.AEAD
	kind   byte
	mu     sync.Mutex
	doomed map[string]bool
}

func (c *preparationLossConn) WriteTo(p []byte, a net.Addr) (int, error) {
	_, _, kind, _, err := openHop(c.aead, p, hopServerAD)
	if err == nil && kind == c.kind {
		c.mu.Lock()
		drop := c.doomed[a.String()]
		if !drop && len(c.doomed) < 16 {
			c.doomed[a.String()] = true
			drop = true
		}
		c.mu.Unlock()
		if drop {
			return len(p), nil
		}
	}
	return c.PacketConn.WriteTo(p, a)
}

func TestPoolPreparationRecoversFromLostConfirmations(t *testing.T) {
	testPoolPreparationRecovery(t, false)
}
func TestBufferedPreparationRecoversFromLostConfirmations(t *testing.T) {
	testPoolPreparationRecovery(t, true)
}
func testPoolPreparationRecovery(t *testing.T, buffered bool) {
	for _, kind := range []byte{3, 7} {
		name := "probe"
		if kind == 7 {
			name = "activation"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			key := [32]byte{37}
			aead, _ := chacha20poly1305.NewX(key[:])
			raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			lossy := &preparationLossConn{PacketConn: raw, aead: aead, kind: kind, doomed: map[string]bool{}}
			server, err := newHopServer(lossy, key)
			if err != nil {
				raw.Close()
				t.Fatal(err)
			}
			defer server.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, addr, e := server.ReadFrom(buf)
					if e != nil {
						return
					}
					if _, e = server.WriteTo(buf[:n], addr); e != nil {
						return
					}
				}
			}()
			ports, err := openVPNPortQuarantine(filepath.Join(t.TempDir(), "ports"), 330*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ports.Close()
			ports.enableThroughput()
			factory := func() (net.PacketConn, error) {
				return ports.allocate(ctx, raw.LocalAddr().String(), func() (net.PacketConn, error) {
					if buffered {
						return measureFreshUDP(ctx, "")
					}
					return net.ListenPacket("udp4", "127.0.0.1:0")
				})
			}
			client, err := newHopClientMode(ctx, key, raw.LocalAddr(), 3000, factory, true, true, true, true, buffered)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(10 * time.Second))
			started := time.Now()
			for i := 0; i < 24; i++ {
				payload := bytes.Repeat([]byte{byte(i + 1)}, 1024)
				if _, err = client.WriteTo(payload, raw.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, 2048)
				n, _, e := client.ReadFrom(got)
				if e != nil {
					t.Fatal(e)
				}
				if !bytes.Equal(got[:n], payload) {
					t.Fatal("corrupted data after preparation loss")
				}
			}
			if time.Since(started) > 8*time.Second {
				t.Fatal("recovery waited for advertised 30-second lease")
			}
			lossy.mu.Lock()
			count := len(lossy.doomed)
			lossy.mu.Unlock()
			if count != 16 {
				t.Fatalf("loss scenario not exercised: %d tuples", count)
			}
			client.mu.Lock()
			pending := 0
			for _, s := range client.sockets {
				if s.retired.IsZero() && !s.poolReady {
					pending++
				}
			}
			client.mu.Unlock()
			limit := 8
			if buffered {
				limit = 12
			}
			if pending > limit {
				t.Fatalf("unbounded preparation pipeline: %d", pending)
			}
		})
	}
}

func TestPoolPreparationDeadlineAndReadyAge(t *testing.T) {
	now := time.Now()
	c := &hopClientConn{steady: true, capacity: true, throughput: true, fast: true}
	pending := &hopSocket{created: now.Add(-3 * time.Second), lease: 30 * time.Second}
	if !c.poolUseExpired(pending, now) {
		t.Fatal("unconfirmed path still occupies reserve for 30 seconds")
	}
	if c.poolCanPrepare(0, 8) || !c.poolCanPrepare(0, 7) || c.poolCanPrepare(16, 0) {
		t.Fatal("preparation bounds violated")
	}
	s := &hopSocket{created: now.Add(-time.Second), probeToken: 42}
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], 42)
	c.receivedControlLocked(s, 7, token[:], now)
	c.receivedControlLocked(s, 7, token[:], now.Add(time.Second))
	if s.readyAt != now {
		t.Fatal("duplicate ACK renewed ready lifetime")
	}
	if c.poolUseExpired(s, now.Add(time.Second)) {
		t.Fatal("preparation consumed usable ready lifetime")
	}
	if !c.poolUseExpired(s, now.Add(3*time.Second)) {
		t.Fatal("ready lifetime not bounded")
	}
	c.throughput = false
	if c.poolUseExpired(pending, now) {
		t.Fatal("baseline preparation lease changed")
	}
}
