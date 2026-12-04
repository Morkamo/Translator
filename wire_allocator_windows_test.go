//go:build windows

package main

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestWindowsUDPPortAllocationDiagnostic(t *testing.T) {
	ip, control, e := interfaceBinding("Ethernet")
	if e != nil {
		t.Skip("Ethernet diagnostic is unavailable on this host")
	}
	cfg := net.ListenConfig{Control: control}
	used := map[string]bool{}
	duplicates, streak, maxStreak, errors := 0, 0, 0, 0
	start := time.Now()
	for i := 0; i < 5000; i++ {
		if time.Since(start) > 15*time.Second {
			t.Fatal("allocation diagnostic exceeded time budget")
		}
		p, e := cfg.ListenPacket(context.Background(), "udp4", net.JoinHostPort(ip.String(), "0"))
		if e != nil {
			errors++
			continue
		}
		name := p.LocalAddr().String()
		if used[name] {
			duplicates++
			streak++
			if streak > maxStreak {
				maxStreak = streak
			}
		} else {
			used[name] = true
			streak = 0
		}
		p.Close()
	}
	t.Logf("bind-only, NO PACKETS: attempts=5000 unique=%d duplicates=%d longest_duplicate_streak=%d errors=%d elapsed=%v", len(used), duplicates, maxStreak, errors, time.Since(start))
}
