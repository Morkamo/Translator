package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func relayPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	c, e := net.Dial("tcp4", ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	return c.(*net.TCPConn), (<-ch).(*net.TCPConn)
}
func TestVPNHalfClosedOrphanReleased(t *testing.T) {
	a, ar := relayPair(t)
	b, br := relayPair(t)
	defer a.Close()
	defer b.Close()
	defer ar.Close()
	defer br.Close()
	done := make(chan error, 1)
	go func() {
		done <- vpnDuplex(context.Background(), ar, br, ar.CloseWrite, br.CloseWrite, func() { ar.Close(); br.Close() }, time.Second, 80*time.Millisecond)
	}()
	a.CloseWrite()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("half-closed stream retained its worker")
	}
}
func TestVPNHalfCloseKeepsProgressingDownload(t *testing.T) {
	a, ar := relayPair(t)
	b, br := relayPair(t)
	defer a.Close()
	defer b.Close()
	defer ar.Close()
	defer br.Close()
	a.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		done <- vpnDuplex(context.Background(), ar, br, ar.CloseWrite, br.CloseWrite, func() { ar.Close(); br.Close() }, time.Second, 150*time.Millisecond)
	}()
	a.CloseWrite()
	go func() {
		for i := 0; i < 12; i++ {
			b.Write([]byte("x"))
			time.Sleep(25 * time.Millisecond)
		}
		b.CloseWrite()
	}()
	got, e := io.ReadAll(a)
	if e != nil || !bytes.Equal(got, bytes.Repeat([]byte("x"), 12)) {
		t.Fatal("continuing download truncated", len(got), e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("relay did not exit")
	}
}
