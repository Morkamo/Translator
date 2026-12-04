package main

import (
	"context"
	"encoding/binary"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"sync"
	"testing"
	"time"
)

func TestSpareProbeDoesNotSelectRoute(t *testing.T) {
	raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	key := [32]byte{13, 14}
	server, e := newHopServer(raw, key)
	if e != nil {
		t.Fatal(e)
	}
	a, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	a.SetDeadline(time.Now().Add(2 * time.Second))
	b.SetDeadline(time.Now().Add(2 * time.Second))
	aead, _ := chacha20poly1305.NewX(key[:])
	id := [16]byte{7, 8}
	type delivery struct {
		addr net.Addr
		data string
	}
	got := make(chan delivery, 4)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, e := server.ReadFrom(buf)
			if e != nil {
				return
			}
			got <- delivery{addr, string(buf[:n])}
		}
	}()
	send := func(pc net.PacketConn, seq uint64, kind byte, data []byte) {
		t.Helper()
		packet, e := sealHop(aead, id, seq, kind, data, hopClientAD)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = pc.WriteTo(packet, raw.LocalAddr()); e != nil {
			t.Fatal(e)
		}
	}
	receive := func() delivery {
		t.Helper()
		select {
		case v := <-got:
			return v
		case <-time.After(time.Second):
			t.Fatal("server delivery timeout")
			return delivery{}
		}
	}
	read := func(pc net.PacketConn, want byte) {
		t.Helper()
		buf := make([]byte, 1500)
		n, _, e := pc.ReadFrom(buf)
		if e != nil {
			t.Fatal(e)
		}
		_, _, kind, _, e := openHop(aead, buf[:n], hopServerAD)
		if e != nil || kind != want {
			t.Fatalf("unexpected response %d: %v", kind, e)
		}
	}
	send(a, 1, 0, []byte("first"))
	logical := receive().addr
	send(b, 5, 2, make([]byte, 8))
	read(b, 3)
	if _, e = server.WriteTo([]byte("still first"), logical); e != nil {
		t.Fatal(e)
	}
	read(a, 0)
	// A reordered activation older than a probe still selects the new path.
	send(b, 4, 0, []byte("activate"))
	receive()
	// Older authenticated data must not roll the route back to the old socket.
	send(a, 3, 0, []byte("late"))
	receive()
	if _, e = server.WriteTo([]byte("new route"), logical); e != nil {
		t.Fatal(e)
	}
	read(b, 0)
	if s := server.statsFor(logical); s.Rotations != 1 || s.LastEndpoint != b.LocalAddr().String() {
		t.Fatalf("wrong route: %+v", s)
	}
}

func TestPreparedPathRecoversBlackhole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer raw.Close()
	capper := &perPortCap{PacketConn: raw, bytes: make(map[string]int)}
	key := [32]byte{22, 23}
	server, e := newHopServer(capper, key)
	if e != nil {
		t.Fatal(e)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, e := server.ReadFrom(buf)
			if e != nil {
				return
			}
			server.WriteTo(buf[:n], a)
		}
	}()
	client, e := newHopClient(ctx, key, raw.LocalAddr(), 3000, func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") })
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	deadline := time.Now().Add(time.Second)
	var active string
	for {
		client.mu.Lock()
		ready := 0
		for _, s := range client.sockets {
			if s.standby && !s.validated.IsZero() {
				ready++
			}
		}
		active = client.current.pc.LocalAddr().String()
		client.mu.Unlock()
		if ready >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spare paths not validated")
		}
		time.Sleep(10 * time.Millisecond)
	}
	capper.mu.Lock()
	capper.bytes[active] = 16384
	capper.mu.Unlock()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			client.WriteTo([]byte("echo"), raw.LocalAddr())
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer close(done)
	client.SetReadDeadline(time.Now().Add(1800 * time.Millisecond))
	buf := make([]byte, 1500)
	n, _, e := client.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	if string(buf[:n]) != "echo" {
		t.Fatal("wrong echo")
	}
	stats := client.snapshot()
	if stats.PreparedSwitches < 1 || stats.RecoverySwitches < 1 {
		t.Fatalf("recovery did not use prepared path: %+v", stats)
	}
	if elapsed := time.Since(start); elapsed >= 1800*time.Millisecond {
		t.Fatalf("slow recovery %s", elapsed)
	}
	t.Logf("blackhole recovered after %s", time.Since(start))
}

func TestRecoveryWaitsForOutstandingProbe(t *testing.T) {
	now := time.Now()
	timeout := 550 * time.Millisecond
	cases := []struct {
		name  string
		probe time.Time
		reply time.Time
		want  bool
	}{
		{"healthy request in flight after heartbeat gap", now.Add(-100 * time.Millisecond), now.Add(-700 * time.Millisecond), false},
		{"idle without outstanding request", time.Time{}, now.Add(-5 * time.Second), false},
		{"expired unanswered request", now.Add(-700 * time.Millisecond), now.Add(-time.Second), true},
		{"data proves path healthy after request", now.Add(-700 * time.Millisecond), now.Add(-50 * time.Millisecond), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := hopSocket{probeKind: 1, probeAt: tc.probe, lastReply: tc.reply}
			if got := s.unansweredProbeExpired(now, timeout); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	s := hopSocket{probeKind: 2, probeAt: now.Add(-time.Second), lastReply: now.Add(-2 * time.Second)}
	if s.unansweredProbeExpired(now, timeout) {
		t.Fatal("standby request triggered active-path recovery")
	}
}

func TestProbeRTTExcludesProcessingDelay(t *testing.T) {
	received := time.Now().Add(-200 * time.Millisecond)
	s := &hopSocket{probeKind: 1, probeToken: 42, probeAt: received.Add(-70 * time.Millisecond)}
	c := &hopClientConn{current: s}
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], 42)
	c.receivedControlLocked(s, 1, token[:], received)
	if c.stats.RTTMillis < 69 || c.stats.RTTMillis > 71 {
		t.Fatalf("processing inflated RTT: %f", c.stats.RTTMillis)
	}
	if c.stats.ProcessingMaxMillis < 190 {
		t.Fatal("processing delay was not recorded")
	}
}

func TestBlockedEventSinkDoesNotBlockTransport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	key := [32]byte{17, 18}
	c, e := newHopClient(ctx, key, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}, 0, func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") })
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	var once sync.Once
	c.setLogger(func(string, ...any) { once.Do(func() { close(entered) }); <-release })
	c.mu.Lock()
	c.event("blocked output")
	c.mu.Unlock()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("sink did not run")
	}
	done := make(chan struct{})
	go func() { c.snapshot(); close(done) }()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("blocked output held transport mutex")
	}
}
