package main

import (
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestSteadyLeaseNeverRenewsCredit(t *testing.T) {
	c := &hopServerConn{}
	p := &hopPeer{}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	data := make([]byte, 9)
	binary.BigEndian.PutUint64(data, 55)
	data[8] = 30
	start := time.Now()
	c.registerCreditLocked(p, a, 2, data)
	expires := p.paths[0].expires
	if expires.Sub(start) < 29*time.Second {
		t.Fatal("long lease not granted")
	}
	c.registerCreditLocked(p, a, 4, data[:8])
	p.paths[0].remaining = 500
	c.registerCreditLocked(p, a, 2, data)
	c.registerCreditLocked(p, a, 4, data[:8])
	if p.paths[0].remaining != 500 || p.paths[0].expires != expires {
		t.Fatal("credit/lease renewed")
	}
	s := &hopSocket{created: start, retired: start, lease: 30 * time.Second}
	if s.poolCanClose(start.Add(5*time.Second), time.Second) {
		t.Fatal("closed before extended lease")
	}
	if !s.poolCanClose(start.Add(32*time.Second), time.Second) {
		t.Fatal("socket leaked")
	}
}
func TestSteadyPersistentGovernor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports")
	q, e := openVPNPortQuarantine(path, 330*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	q.now = func() time.Time { return now }
	q.enableSteady()
	factory := func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") }
	pc, e := q.allocate(context.Background(), "server", factory)
	if e != nil {
		t.Fatal(e)
	}
	pc.Close()
	q.Close()
	q, e = openVPNPortQuarantine(path, 330*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	q.now = func() time.Time { return now }
	q.enableSteady()
	called := false
	_, e = q.allocate(context.Background(), "server", func() (net.PacketConn, error) { called = true; return factory() })
	if e == nil || called {
		t.Fatal("rate limit lost on restart")
	}
	now = now.Add(time.Second)
	q.pauseSteady()
	now = now.Add(59 * time.Second)
	_, e = q.allocate(context.Background(), "server", factory)
	if e == nil {
		t.Fatal("cooldown bypass")
	}
	now = now.Add(2 * time.Second)
	q.mu.Lock()
	for i := 0; i < 1800; i++ {
		q.used[time.Unix(int64(i), 0).String()] = now.Add(time.Minute).UnixMilli()
	}
	q.mu.Unlock()
	_, e = q.allocate(context.Background(), "server", factory)
	if e == nil {
		t.Fatal("window budget bypass")
	}
}
