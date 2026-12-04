package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestVPNHealthSmallAndBulk(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go serveVPNHealth(b)
	var ack [1]byte
	a.SetDeadline(time.Now().Add(time.Second))
	if _, e := io.ReadFull(a, ack[:]); e != nil || ack[0] != replyOK {
		t.Fatal("health not ready", e)
	}
	for _, size := range []int{32, vpnHealthMax} {
		if _, e := probeVPNHealthTimeout(a, size, time.Second); e != nil {
			t.Fatal(size, e)
		}
	}
}
func TestVPNHealthDetectsBulkStallDespiteSmallReply(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			body, e := readHealthFrame(b)
			if e != nil {
				return
			}
			if len(body) > 32 {
				<-stop
				return
			}
			if writeHealthFrame(b, body) != nil {
				return
			}
		}
	}()
	if _, e := probeVPNHealthTimeout(a, 32, time.Second); e != nil {
		t.Fatal("small probe failed", e)
	}
	if _, e := probeVPNHealthTimeout(a, vpnHealthMax, 80*time.Millisecond); e == nil {
		t.Fatal("bulk stall was incorrectly reported healthy")
	}
}
func TestVPNCooldownRespectsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	p := &vpnPool{ctx: context.Background(), notBefore: time.Now().Add(time.Minute)}
	_, e := p.get(ctx)
	if e != context.DeadlineExceeded {
		t.Fatal("cooldown attempted dial or ignored cancellation", e)
	}
	if p.dials.Load() != 0 {
		t.Fatal("dial attempted during cooldown")
	}
}
