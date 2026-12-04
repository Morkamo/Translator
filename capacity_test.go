package main

import (
	"encoding/binary"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"testing"
	"time"
)

func TestCapacityCreditAndNoRefill(t *testing.T) {
	c := &hopServerConn{}
	p := &hopPeer{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	token := make([]byte, 10)
	binary.BigEndian.PutUint64(token, 55)
	token[8] = 30
	token[9] = 12
	c.registerCreditLocked(p, addr, 2, token)
	c.registerCreditLocked(p, addr, 4, token[:8])
	if p.paths[0].remaining != 12000 {
		t.Fatal("wrong capacity")
	}
	expiry := p.paths[0].expires
	p.paths[0].remaining = 500
	c.registerCreditLocked(p, addr, 2, token)
	c.registerCreditLocked(p, addr, 4, token[:8])
	if p.paths[0].remaining != 500 || p.paths[0].expires != expiry {
		t.Fatal("capacity refilled")
	}
	// A legacy or Steady path must not be upgraded by later requests.
	q := &hopPeer{}
	c.registerCreditLocked(q, addr, 2, token[:9])
	c.registerCreditLocked(q, addr, 4, token[:8])
	c.registerCreditLocked(q, addr, 2, token)
	if q.paths[0].limit != 6000 || q.paths[0].remaining != 6000 {
		t.Fatal("legacy budget changed")
	}
	client := &hopClientConn{steady: true, capacity: true}
	if client.reserveWidth() != 4 || client.pathLease() != 30*time.Second || client.downCeiling() != 10800 {
		t.Fatal("capacity altered flow limits")
	}
}
func TestCapacityEnvelopeValidation(t *testing.T) {
	a, _ := chacha20poly1305.NewX(make([]byte, 32))
	token := make([]byte, 10)
	token[8] = 30
	token[9] = 12
	packet, _ := sealHop(a, [16]byte{1}, 1, 2, token, hopClientAD)
	if _, _, _, _, e := openHop(a, packet, hopClientAD); e != nil {
		t.Fatal(e)
	}
	token[9] = 255
	packet, _ = sealHop(a, [16]byte{1}, 1, 2, token, hopClientAD)
	if _, _, _, _, e := openHop(a, packet, hopClientAD); e == nil {
		t.Fatal("arbitrary capacity accepted")
	}
}
