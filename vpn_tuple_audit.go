package main

import (
	"fmt"
	"sync"
	"time"
)

// Across logical QUIC peers: NAT can map different local ports to a public
// tuple already seen by the network. Only authenticated traffic is counted.
type vpnTupleCount struct {
	last     time.Time
	id       [16]byte
	up, down uint64
}
type vpnTupleAudit struct {
	mu              sync.Mutex
	tuples          map[string]*vpnTupleCount
	now             func() time.Time
	nextPrune       time.Time
	reused, dropped uint64
}

func newVPNTupleAudit() *vpnTupleAudit {
	return &vpnTupleAudit{tuples: map[string]*vpnTupleCount{}, now: time.Now}
}
func (a *vpnTupleAudit) record(tuple string, id [16]byte, n int, down bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !now.Before(a.nextPrune) {
		for k, v := range a.tuples {
			if now.Sub(v.last) >= 5*time.Minute {
				delete(a.tuples, k)
			}
		}
		a.nextPrune = now.Add(time.Minute)
	}
	v := a.tuples[tuple]
	if v == nil || now.Sub(v.last) >= 5*time.Minute {
		if v == nil && len(a.tuples) >= 65536 {
			a.dropped++
			return
		}
		v = &vpnTupleCount{id: id}
		a.tuples[tuple] = v
	} else if v.id != id {
		a.reused++
		v.id = id
	}
	v.last = now
	if down {
		v.down += uint64(n)
	} else {
		v.up += uint64(n)
	}
}
func (a *vpnTupleAudit) summary() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var maxUp, maxDown, maxTotal uint64
	over := 0
	for _, v := range a.tuples {
		maxUp = max(maxUp, v.up)
		maxDown = max(maxDown, v.down)
		maxTotal = max(maxTotal, v.up+v.down)
		if v.up+v.down >= 12000 {
			over++
		}
	}
	return fmt.Sprintf("public_tuples=%d public_session_changes=%d public_max_up=%d public_max_down=%d public_max_total=%d public_over12k=%d audit_dropped=%d", len(a.tuples), a.reused, maxUp, maxDown, maxTotal, over, a.dropped)
}
