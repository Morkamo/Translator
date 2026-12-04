package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVPNStartupTimeoutWithoutReplies(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pki")
	if e := createPKI(root, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "client", "obfs.key"), make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	silent, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer silent.Close()
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &vpnPool{ctx: life, addr: silent.LocalAddr().String(), pki: filepath.Join(root, "client"), steady: true}
	ctx, stop := context.WithTimeout(life, 250*time.Millisecond)
	defer stop()
	done := make(chan error, 1)
	go func() { _, e := p.get(ctx); done <- e }()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("silent peer accepted")
		}
	case <-time.After(2 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatal("startup blocked beyond context deadline without UDP replies")
	}
	p.Close()
}
