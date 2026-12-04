package main

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Keep envelope control processing independent of QUIC's receive/send queues.
// A congested data queue drops data (recovered by QUIC), never blocks control.
// Used exclusively by the VPN entry points; the SSH transport is unchanged.
type vpnPacket struct {
	data []byte
	addr net.Addr
}
type vpnPacketPump struct {
	net.PacketConn
	queue    chan vpnPacket
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	terminal error
	deadline time.Time
	changed  chan struct{}
	drops    atomic.Uint64
	received atomic.Uint64
}

func newVPNPacketPump(pc net.PacketConn, capacity int) *vpnPacketPump {
	p := &vpnPacketPump{PacketConn: pc, queue: make(chan vpnPacket, capacity), done: make(chan struct{}), changed: make(chan struct{})}
	go p.receive()
	return p
}
func (p *vpnPacketPump) receive() {
	defer close(p.done)
	buf := make([]byte, 65535)
	for {
		n, a, e := p.PacketConn.ReadFrom(buf)
		if e != nil {
			p.mu.Lock()
			p.terminal = e
			close(p.changed)
			p.changed = make(chan struct{})
			p.mu.Unlock()
			return
		}
		p.received.Add(1)
		packet := vpnPacket{append([]byte(nil), buf[:n]...), a}
		select {
		case p.queue <- packet:
		default:
			p.drops.Add(1)
		}
	}
}
func (p *vpnPacketPump) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		p.mu.Lock()
		err, deadline, changed := p.terminal, p.deadline, p.changed
		p.mu.Unlock()
		if err != nil {
			return 0, nil, err
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		var packet vpnPacket
		retry := false
		select {
		case packet = <-p.queue:
		case <-changed:
			retry = true
		case <-timeout:
			err = os.ErrDeadlineExceeded
		case <-p.done:
			err = net.ErrClosed
		}
		if timer != nil {
			timer.Stop()
		}
		if err != nil {
			return 0, nil, err
		}
		if retry {
			continue
		}
		if len(packet.data) > len(buf) {
			continue
		}
		return copy(buf, packet.data), packet.addr, nil
	}
}
func (p *vpnPacketPump) Close() error {
	var err error
	p.once.Do(func() { err = p.PacketConn.Close() })
	<-p.done
	return err
}
func (p *vpnPacketPump) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.deadline = t
	close(p.changed)
	p.changed = make(chan struct{})
	p.mu.Unlock()
	return nil
}
func (p *vpnPacketPump) SetWriteDeadline(t time.Time) error { return p.PacketConn.SetWriteDeadline(t) }
func (p *vpnPacketPump) SetDeadline(t time.Time) error {
	p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}
func (p *vpnPacketPump) SetReadBuffer(n int) error {
	if b, ok := p.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return b.SetReadBuffer(n)
	}
	return nil
}
func (p *vpnPacketPump) SetWriteBuffer(n int) error {
	if b, ok := p.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return b.SetWriteBuffer(n)
	}
	return nil
}

func (p *vpnPacketPump) report(role string, event func(string, ...any), extra ...func() string) {
	go func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-p.done:
				return
			case <-tick.C:
				event("VPN data pump role=%s packets=%d queue=%d dropped=%d", role, p.received.Load(), len(p.queue), p.drops.Load())
				if len(extra) > 0 {
					event("VPN control counters role=%s %s", role, extra[0]())
				}
			}
		}
	}()
}
