package main

import (
	"context"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"testing"
	"time"
)

// Negative controls reproduce the bug: when QUIC stops reading data, the old
// implementation stops servicing control even though sockets remain alive.
func TestVPNServerControlWhenQUICReaderStops(t *testing.T) {
	for _, decoupled := range []bool{false, true} {
		t.Run(map[bool]string{false: "old-blocks", true: "pump-keeps-control"}[decoupled], func(t *testing.T) {
			raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			key := [32]byte{42}
			base, e := newHopServer(raw, key)
			if e != nil {
				t.Fatal(e)
			}
			defer base.Close()
			client, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			var reader net.PacketConn = base
			if decoupled {
				pump := newVPNPacketPump(base, 1)
				defer pump.Close()
				reader = pump
			}
			a, _ := chacha20poly1305.NewX(key[:])
			id := [16]byte{77}
			send := func(seq uint64, kind byte, payload []byte) {
				p, _ := sealHop(a, id, seq, kind, payload, hopClientAD)
				client.WriteTo(p, raw.LocalAddr())
			}
			send(1, 0, []byte("initial"))
			reader.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 2048)
			if _, _, e = reader.ReadFrom(buf); e != nil {
				t.Fatal(e)
			}
			// Stop the data consumer and fill its queue, then try to prepare a new path.
			send(2, 0, []byte("a"))
			send(3, 0, []byte("b"))
			send(4, 2, []byte{0, 0, 0, 0, 0, 0, 0, 1})
			client.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			n, _, err := client.ReadFrom(buf)
			if decoupled {
				if err != nil {
					t.Fatal("control stalled", err)
				}
				_, _, kind, _, e := openHop(a, buf[:n], hopServerAD)
				if e != nil || kind != 3 {
					t.Fatal("wrong control response", e)
				}
			} else if err == nil {
				t.Fatal("negative control did not reproduce stalled control")
			}
		})
	}
}
func TestVPNClientControlWithFullQUICQueue(t *testing.T) {
	for _, decoupled := range []bool{false, true} {
		t.Run(map[bool]string{false: "old-blocks", true: "pump-keeps-control"}[decoupled], func(t *testing.T) {
			remote, _ := net.ListenPacket("udp4", "127.0.0.1:0")
			defer remote.Close()
			local, _ := net.ListenPacket("udp4", "127.0.0.1:0")
			ctx, cancel := context.WithCancel(context.Background())
			key := [32]byte{51}
			a, _ := chacha20poly1305.NewX(key[:])
			id := [16]byte{72}
			s := &hopSocket{pc: local, probeToken: 7}
			base := &hopClientConn{ctx: ctx, cancel: cancel, aead: a, id: id, remote: remote.LocalAddr(), fast: true, rx: make(chan hopRead, 1), changed: make(chan struct{}), sockets: []*hopSocket{s}, initial: local.LocalAddr()}
			base.wg.Add(1)
			go base.readSocket(s)
			defer base.Close()
			if decoupled {
				pump := newVPNPacketPump(base, 1)
				defer pump.Close()
			}
			for seq := uint64(1); seq <= 16; seq++ {
				p, _ := sealHop(a, id, seq, 0, []byte("data"), hopServerAD)
				remote.WriteTo(p, local.LocalAddr())
			}
			p, _ := sealHop(a, id, 17, 7, []byte{0, 0, 0, 0, 0, 0, 0, 7}, hopServerAD)
			remote.WriteTo(p, local.LocalAddr())
			deadline := time.Now().Add(150 * time.Millisecond)
			ready := false
			for time.Now().Before(deadline) {
				base.mu.Lock()
				ready = s.poolReady
				base.mu.Unlock()
				if ready {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if ready != decoupled {
				t.Fatalf("activation ACK processing: ready=%v decoupled=%v", ready, decoupled)
			}
		})
	}
}
