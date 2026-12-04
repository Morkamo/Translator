package main

import (
	"crypto/cipher"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func TestCreditCannotBeRenewedOrForged(t *testing.T) {
	c := &hopServerConn{}
	p := &hopPeer{}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], 42)
	c.registerCreditLocked(p, a, 4, token[:])
	if p.pooled {
		t.Fatal("unprobed address granted credit")
	}
	c.registerCreditLocked(p, a, 2, token[:])
	token[7]++
	c.registerCreditLocked(p, a, 4, token[:])
	if p.pooled {
		t.Fatal("wrong token granted credit")
	}
	token[7]--
	c.registerCreditLocked(p, a, 4, token[:])
	if !p.pooled || p.paths[0].remaining != poolCredit {
		t.Fatal("credit missing")
	}
	p.paths[0].remaining = 123
	c.registerCreditLocked(p, a, 4, token[:])
	if p.paths[0].remaining != 123 {
		t.Fatal("duplicate registration renewed credit")
	}
}

func TestReplayWindowAcrossParallelPaths(t *testing.T) {
	var w replayWindow
	if !w.accept(1) || !w.accept(1000) || !w.accept(2) || w.accept(2) {
		t.Fatal("reorder or duplicate handling")
	}
	if !w.accept(10000) || w.accept(3) {
		t.Fatal("expired sequence accepted")
	}
}

// The existing cap integration runs a bidirectional integrity check. This
// delayed variant includes real feedback latency, not just localhost speed.
type delayedPacketConn struct {
	net.PacketConn
	delay time.Duration
}

func (c delayedPacketConn) WriteTo(p []byte, a net.Addr) (int, error) {
	copyPacket := append([]byte(nil), p...)
	time.AfterFunc(c.delay, func() { _, _ = c.PacketConn.WriteTo(copyPacket, a) })
	return len(p), nil
}
func (c delayedPacketConn) SetReadBuffer(n int) error {
	return c.PacketConn.(interface{ SetReadBuffer(int) error }).SetReadBuffer(n)
}
func (c delayedPacketConn) SetWriteBuffer(n int) error {
	return c.PacketConn.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(n)
}

func TestRevocationCannotBeUndoneByDelayedActivation(t *testing.T) {
	for _, activateFirst := range []bool{false, true} {
		c := &hopServerConn{}
		p := &hopPeer{}
		a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1245}
		var token [8]byte
		binary.BigEndian.PutUint64(token[:], 51)
		c.registerCreditLocked(p, a, 2, token[:])
		if activateFirst {
			c.registerCreditLocked(p, a, 4, token[:])
		}
		if !c.registerCreditLocked(p, a, 5, token[:]) {
			t.Fatal("revocation was not acknowledged")
		}
		if c.registerCreditLocked(p, a, 4, token[:]) || p.paths[0].remaining != 0 {
			t.Fatal("delayed activation resurrected a retired address")
		}
		if !c.registerCreditLocked(p, a, 5, token[:]) {
			t.Fatal("duplicate revocation must acknowledge again")
		}
	}
}

func TestLostRevocationKeepsSocketForLease(t *testing.T) {
	start := time.Now()
	s := &hopSocket{created: start, retired: start.Add(100 * time.Millisecond)}
	if s.poolCanClose(start.Add(time.Second), 500*time.Millisecond) {
		t.Fatal("socket closed while server could still send")
	}
	if !s.poolCanClose(start.Add(poolLease+time.Second), 500*time.Millisecond) {
		t.Fatal("socket leaked after lease and drain")
	}
	s.revokeAck = start.Add(200 * time.Millisecond)
	if s.poolCanClose(start.Add(400*time.Millisecond), 500*time.Millisecond) {
		t.Fatal("in-flight drain was skipped")
	}
	if !s.poolCanClose(start.Add(time.Second), 500*time.Millisecond) {
		t.Fatal("acknowledged socket was not released")
	}
}

// Lose the first revoke and the first revoke ACK on every tuple. Real data
// must still arrive intact while retirement uses retries and lease fallback.
type lossyControlConn struct {
	net.PacketConn
	aead              cipher.AEAD
	mu                sync.Mutex
	requests, replies map[string]bool
}

func (c *lossyControlConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, e := c.PacketConn.ReadFrom(p)
		if e != nil {
			return n, a, e
		}
		_, _, kind, _, err := openHop(c.aead, p[:n], hopClientAD)
		c.mu.Lock()
		drop := err == nil && kind == 5 && !c.requests[a.String()]
		if drop {
			c.requests[a.String()] = true
		}
		c.mu.Unlock()
		if !drop {
			return n, a, nil
		}
	}
}
func (c *lossyControlConn) WriteTo(p []byte, a net.Addr) (int, error) {
	_, _, kind, _, err := openHop(c.aead, p, hopServerAD)
	c.mu.Lock()
	drop := err == nil && kind == 6 && !c.replies[a.String()]
	if drop {
		c.replies[a.String()] = true
	}
	c.mu.Unlock()
	if drop {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, a)
}
func (c *lossyControlConn) SetReadBuffer(n int) error {
	return c.PacketConn.(interface{ SetReadBuffer(int) error }).SetReadBuffer(n)
}
func (c *lossyControlConn) SetWriteBuffer(n int) error {
	return c.PacketConn.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(n)
}
