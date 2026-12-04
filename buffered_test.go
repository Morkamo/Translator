package main

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestBufferedReserveKeepsWireBudgets(t *testing.T) {
	c := &hopClientConn{steady: true, capacity: true, throughput: true, buffered: true}
	if c.reserveWidth() != 32 || c.downCeiling() != 10800 || c.pathLease() != 30*time.Second {
		t.Fatal("wrong buffered or wire limits")
	}
	if !c.poolCanPrepare(0, 11) || c.poolCanPrepare(0, 12) || c.poolCanPrepare(32, 0) {
		t.Fatal("unbounded pipeline")
	}
	now := time.Now()
	s := &hopSocket{created: now, readyAt: now, poolReady: true}
	if c.poolUseExpired(s, now.Add(2500*time.Millisecond)) || !c.poolUseExpired(s, now.Add(3100*time.Millisecond)) {
		t.Fatal("wrong ready lifetime")
	}
	s.poolReady = false
	if !c.poolUseExpired(s, now.Add(2100*time.Millisecond)) {
		t.Fatal("preparation timeout removed")
	}
	q := &vpnPortQuarantine{used: map[string]int64{}, now: time.Now}
	q.enableThroughput()
	if q.allocationInterval() != 25*time.Millisecond || q.retainedLimit() != 12000 {
		t.Fatal("buffering raised flow creation limits")
	}
}

// Binding only: no packets, routes, firewall changes or network load. A
// populated persistent quarantine must not force a new-port exhaustion.
func TestRandomUDPAllocationWithPopulatedQuarantine(t *testing.T) {
	q, err := openVPNPortQuarantine(filepath.Join(t.TempDir(), "ports"), 330*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	for port := 49152; port < 53152; port++ {
		if ok, err := q.claim("server|" + net.JoinHostPort("0.0.0.0", strconv.Itoa(port))); err != nil || !ok {
			t.Fatal("seed quarantine", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for i := 0; i < 600; i++ {
		pc, err := q.allocate(ctx, "server", func() (net.PacketConn, error) { return measureFreshUDP(ctx, "") })
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		if port < 49152 || port > 65535 {
			pc.Close()
			t.Fatal("source port outside ephemeral range")
		}
		pc.Close()
	}
	if q.exhausted != 0 || q.accepted != 4600 {
		t.Fatal("fresh allocation lost quarantine accounting")
	}
}

func TestExplicitUDPPortErrors(t *testing.T) {
	if _, err := measureUDP(context.Background(), "", -1); err == nil {
		t.Fatal("invalid bind accepted")
	}
	pc, err := measureFreshUDP(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, err = measureUDP(context.Background(), "", pc.LocalAddr().(*net.UDPAddr).Port)
	if err == nil || !udpPortUnavailable(err) {
		t.Fatal("occupied UDP port not recognized", err)
	}
}
