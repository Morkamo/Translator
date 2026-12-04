package main

import (
	"bytes"
	"context"
	"encoding/json"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWireDiagnosticAuthenticatedEcho(t *testing.T) {
	raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	key := [32]byte{64}
	base, e := newHopServer(raw, key)
	if e != nil {
		t.Fatal(e)
	}
	base.wireDiag = true
	pump := newVPNPacketPump(base, 1)
	defer pump.Close()
	c, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	a, _ := chacha20poly1305.NewX(key[:])
	id := [16]byte{55}
	payload := bytes.Repeat([]byte{7}, 1200)
	packet, _ := sealHop(a, id, 1, 8, payload, hopClientAD)
	c.WriteTo(packet, raw.LocalAddr())
	buf := make([]byte, 2048)
	n, _, e := c.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	got, seq, kind, data, e := openHop(a, buf[:n], hopServerAD)
	if e != nil || got != id || seq != 1 || kind != 9 || !bytes.Equal(data, payload) {
		t.Fatal("wrong authenticated echo", e)
	}
	packet[len(packet)-1] ^= 1
	c.WriteTo(packet, raw.LocalAddr())
	c.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if _, _, e = c.ReadFrom(buf); e == nil {
		t.Fatal("tampered request echoed")
	}
	if base.echoRx.Load() != 1 || base.echoTx.Load() != 1 {
		t.Fatal("unexpected echo counters")
	}
}
func TestWireFixedConcurrentReceiver(t *testing.T) {
	raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	key := [32]byte{8}
	base, e := newHopServer(raw, key)
	if e != nil {
		t.Fatal(e)
	}
	base.wireDiag = true
	pump := newVPNPacketPump(base, 1)
	defer pump.Close()
	root := t.TempDir()
	if e = os.WriteFile(filepath.Join(root, "obfs.key"), key[:], 0600); e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(root, "result.jsonl")
	if e = wireSuite(context.Background(), []string{"-server", raw.LocalAddr().String(), "-pki", root, "-interface=", "-out", out, "-fixed-only"}); e != nil {
		t.Fatal(e)
	}
	f, _ := os.Open(out)
	defer f.Close()
	var r wireResult
	if e = json.NewDecoder(f).Decode(&r); e != nil || r.Sent != 64 || r.Received != 64 {
		t.Fatal("concurrent receiver lost localhost data", r, e)
	}
}
