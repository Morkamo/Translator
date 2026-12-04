package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStandaloneUDPDiagnostic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dir := t.TempDir()
	key := [32]byte{3, 5, 7}
	if err := os.WriteFile(filepath.Join(dir, "obfs.key"), key[:], 0600); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	server, err := newHopServer(pc, key)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			_, _, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
		}
	}()
	defer func() { pc.Close(); <-done }()
	out := filepath.Join(dir, "latency.jsonl")
	if err = runLatency(ctx, pc.LocalAddr().String(), dir, "", out); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d := json.NewDecoder(f)
	udp := 0
	icmp := 0
	for i := 0; i < 8; i++ {
		var s latencySample
		if err = d.Decode(&s); err != nil {
			t.Fatal(err)
		}
		if s.Protocol == "udp-control" {
			udp++
			if s.Error != "" {
				t.Fatal(s.Error)
			}
		} else {
			icmp++
			if s.Error == "" {
				t.Fatal("ICMP without explicit interface unexpectedly succeeded")
			}
		}
	}
	if udp != 4 || icmp != 4 {
		t.Fatal("missing diagnostic samples")
	}
}
