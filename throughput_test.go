package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// Faster allocation must retain the governor across process restarts and
// must never reuse a tuple or silently enlarge a path's wire budget.
func TestThroughputGovernorRestartAndWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports")
	q, err := openVPNPortQuarantine(path, 330*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	q.now = func() time.Time { return now }
	q.enableThroughput()
	factory := func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") }
	pc, err := q.allocate(context.Background(), "server", factory)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	q.Close()
	q, err = openVPNPortQuarantine(path, 330*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.now = func() time.Time { return now }
	q.enableThroughput()
	called := false
	_, err = q.allocate(context.Background(), "server", func() (net.PacketConn, error) { called = true; return factory() })
	if err == nil || called {
		t.Fatal("restart bypassed allocation interval")
	}
	now = now.Add(26 * time.Millisecond)
	pc, err = q.allocate(context.Background(), "server", factory)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	q.mu.Lock()
	for len(q.used) < 12000 {
		q.used[time.Unix(int64(len(q.used)), 0).String()] = now.Add(time.Minute).UnixMilli()
	}
	q.mu.Unlock()
	now = now.Add(time.Second)
	_, err = q.allocate(context.Background(), "server", factory)
	if err == nil {
		t.Fatal("persistent window limit bypassed")
	}
	c := &hopClientConn{steady: true, capacity: true, throughput: true}
	if c.reserveWidth() != 16 || c.downCeiling() != 10800 || c.pathLease() != 30*time.Second {
		t.Fatal("per-path limits changed")
	}
}

func TestThroughputReadinessDoesNotKeepStalePaths(t *testing.T) {
	now := time.Now()
	c := &hopClientConn{steady: true, capacity: true, throughput: true}
	s := &hopSocket{created: now.Add(-3 * time.Second), poolReady: true, lease: 30 * time.Second}
	if !c.poolUseExpired(s, now) {
		t.Fatal("stale ready path still usable when downlink loss hides credit consumption")
	}
	if s.poolCanClose(now, time.Second) {
		t.Fatal("usable lifetime incorrectly shortened drain lease")
	}
	s.retired = now
	if s.poolCanClose(now.Add(2*time.Second), time.Second) {
		t.Fatal("unacknowledged server path closed before advertised lease")
	}
	c.throughput = false
	if c.poolUseExpired(s, now) {
		t.Fatal("baseline checkpoint behavior changed")
	}
}

func TestThroughputHealthFailureAllowsRateLimitedRecovery(t *testing.T) {
	q, err := openVPNPortQuarantine(filepath.Join(t.TempDir(), "ports"), 330*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	now := time.Now()
	q.now = func() time.Time { return now }
	q.enableThroughput()
	factory := func() (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") }
	pc, err := q.allocate(context.Background(), "server", factory)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	q.pauseAfterHealthFailure(true)
	// The health failure must not bypass pacing, or extend it to a minute.
	if _, err = q.allocate(context.Background(), "server", factory); err == nil {
		t.Fatal("rate limit bypassed during recovery")
	}
	now = now.Add(26 * time.Millisecond)
	pc, err = q.allocate(context.Background(), "server", factory)
	if err != nil {
		t.Fatal("recovery incorrectly blocked by health cooldown", err)
	}
	pc.Close()
	// Previously used tuples remain quarantined despite the recovery.
	for tuple := range q.used {
		ok, err := q.claim(tuple)
		if err != nil || ok {
			t.Fatal("health failure erased tuple quarantine")
		}
	}
}
