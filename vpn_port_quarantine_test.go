package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVPNPortQuarantineRestartAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.jsonl")
	q, err := openVPNPortQuarantine(path, 3*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	q.now = func() time.Time { return now }
	key := "192.0.2.10:8444|192.0.2.20:50001"
	if ok, e := q.claim(key); !ok || e != nil {
		t.Fatal(ok, e)
	}
	if other, e := openVPNPortQuarantine(path, time.Minute); e == nil {
		other.Close()
		t.Fatal("concurrent owner permitted")
	}
	if err = q.Close(); err != nil {
		t.Fatal(err)
	}
	q, err = openVPNPortQuarantine(path, 3*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.now = func() time.Time { return now }
	if ok, e := q.claim(key); ok || e != nil {
		t.Fatal("port reused after restart", ok, e)
	}
	now = now.Add(191 * time.Second)
	if ok, e := q.claim(key); !ok || e != nil {
		t.Fatal("port not released", ok, e)
	}
}
func TestVPNPortQuarantineConcurrentAndCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.jsonl")
	q, err := openVPNPortQuarantine(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, e := q.claim("same")
			if e != nil {
				t.Error(e)
			}
			results <- ok
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	for ok := range results {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatal("claims", count)
	}
	q.mu.Lock()
	q.writes = 4095
	q.mu.Unlock()
	if ok, e := q.claim("after-compaction"); !ok || e != nil {
		t.Fatal(ok, e)
	}
	q.Close()
	q, err = openVPNPortQuarantine(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if ok, e := q.claim("same"); ok || e != nil {
		t.Fatal("lost reservation", ok, e)
	}
	if ok, e := q.claim("after-compaction"); ok || e != nil {
		t.Fatal("lost compacted reservation", ok, e)
	}
}
func TestVPNPortQuarantineExhaustionAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.jsonl")
	q, err := openVPNPortQuarantine(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	q.claim("server|" + pc.LocalAddr().String())
	// Repeated allocation candidates must be closed and never handed to hop.
	_, err = q.allocate(context.Background(), "server", func() (net.PacketConn, error) { return pc, nil })
	if err == nil || !strings.Contains(err.Error(), "no fresh port") {
		t.Fatal(err)
	}
	if _, err = pc.WriteTo([]byte{1}, pc.LocalAddr()); err == nil {
		t.Fatal("rejected socket not closed")
	}
	q.Close()
	if err = os.WriteFile(path, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if q, err = openVPNPortQuarantine(path, time.Minute); err == nil {
		q.Close()
		t.Fatal("corruption silently cleared")
	}
}
func TestVPNTupleAuditAcrossSessions(t *testing.T) {
	a := newVPNTupleAudit()
	now := time.Now()
	a.now = func() time.Time { return now }
	a.record("public:123", [16]byte{1}, 6000, false)
	a.record("public:123", [16]byte{1}, 6000, true)
	a.record("public:123", [16]byte{2}, 100, false)
	s := a.summary()
	for _, want := range []string{"public_session_changes=1", "public_max_total=12100", "public_over12k=1"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
	now = now.Add(6 * time.Minute)
	a.record("public:123", [16]byte{3}, 100, false)
	if !strings.Contains(a.summary(), "public_max_total=100 ") {
		t.Fatal(a.summary())
	}
}
