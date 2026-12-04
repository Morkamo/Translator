package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"github.com/quic-go/quic-go"
	"io"
	"log"
	"time"
)

const vpnHealthMax = 16 << 10

type vpnHealthIO interface {
	io.Reader
	io.Writer
	SetDeadline(time.Time) error
}

func serveVPNHealth(s vpnHealthIO) {
	s.SetDeadline(time.Time{})
	if _, e := s.Write([]byte{replyOK}); e != nil {
		return
	}
	for {
		body, e := readHealthFrame(s)
		if e != nil {
			return
		}
		if e = writeHealthFrame(s, body); e != nil {
			return
		}
	}
}
func readHealthFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 32 || n > vpnHealthMax {
		return nil, fmt.Errorf("invalid health frame size")
	}
	body := make([]byte, n)
	_, e := io.ReadFull(r, body)
	return body, e
}
func writeHealthFrame(w io.Writer, p []byte) error {
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)
	n, e := w.Write(frame)
	if e == nil && n != len(frame) {
		e = io.ErrShortWrite
	}
	return e
}
func openVPNHealth(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
	s, e := conn.OpenStreamSync(ctx)
	if e != nil {
		return nil, e
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	if _, e = s.Write([]byte{probeRequest}); e == nil {
		var h [1]byte
		_, e = io.ReadFull(s, h[:])
		if e == nil && h[0] != replyOK {
			e = fmt.Errorf("health setup rejected")
		}
	}
	if e != nil {
		s.CancelRead(1)
		s.CancelWrite(1)
		return nil, e
	}
	s.SetDeadline(time.Time{})
	return s, nil
}
func probeVPNHealth(s vpnHealthIO, size int) (time.Duration, error) {
	return probeVPNHealthTimeout(s, size, 5*time.Second)
}
func probeVPNHealthTimeout(s vpnHealthIO, size int, timeout time.Duration) (time.Duration, error) {
	body := make([]byte, size)
	if _, e := rand.Read(body); e != nil {
		return 0, e
	}
	start := time.Now()
	s.SetDeadline(start.Add(timeout))
	defer s.SetDeadline(time.Time{})
	if e := writeHealthFrame(s, body); e != nil {
		return 0, e
	}
	for {
		reply, e := readHealthFrame(s)
		if e != nil {
			return 0, e
		}
		if bytes.Equal(body, reply) {
			return time.Since(start), nil
		}
	}
}

// After a partial frame read times out, the next unread byte is not
// necessarily a frame header. A failed health stream must be discarded.
func (p *vpnPool) discardHealth(conn *quic.Conn, health *quic.Stream) {
	if health == nil {
		return
	}
	p.mu.Lock()
	if p.conn == conn && p.health == health {
		p.health = nil
	}
	p.mu.Unlock()
	health.CancelRead(1)
	health.CancelWrite(1)
}
func (p *vpnPool) freshHealth(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
	p.mu.Lock()
	if p.conn != conn {
		p.mu.Unlock()
		return nil, fmt.Errorf("health connection replaced")
	}
	old := p.health
	p.mu.Unlock()
	p.discardHealth(conn, old)
	health, err := openVPNHealth(ctx, conn)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.conn != conn {
		p.mu.Unlock()
		health.CancelRead(1)
		health.CancelWrite(1)
		return nil, fmt.Errorf("health connection replaced")
	}
	p.health = health
	p.mu.Unlock()
	return health, nil
}

type vpnHealthWatch struct {
	failures   int
	downloaded uint64
}

func (w *vpnHealthWatch) healthy(downloaded uint64) { w.failures = 0; w.downloaded = downloaded }
func (w *vpnHealthWatch) failed(downloaded uint64) bool {
	if downloaded > w.downloaded {
		w.healthy(downloaded)
		return false
	}
	w.failures++
	return w.failures >= 2
}

func (p *vpnPool) maintain() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	failures, resets := 0, 0
	var watch vpnHealthWatch
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-timer.C:
		}
		setup, cancel := context.WithTimeout(p.ctx, 10*time.Second)
		conn, err := p.get(setup)
		cancel()
		if err != nil {
			if p.ctx.Err() == nil {
				hopEventLogger("VPN reconnect pending: %v", err)
				log.Printf("VPN CONNECTING: startup failed, retrying in 5s: %v", err)
			}
			timer.Reset(5 * time.Second)
			continue
		}
		p.mu.Lock()
		health := p.health
		p.mu.Unlock()
		if p.recovery {
			fresh, stop := context.WithTimeout(p.ctx, 4*time.Second)
			health, err = p.freshHealth(fresh, conn)
			stop()
		}
		if health == nil && err == nil {
			timer.Reset(time.Second)
			continue
		}
		var small time.Duration
		stage := "setup"
		if err == nil {
			stage = "small"
			small, err = probeVPNHealth(health, 32)
		}
		var bulk time.Duration
		if err == nil {
			stage = "bulk16k"
			size := vpnHealthMax
			if p.steady {
				size = 4096
				stage = "bulk4k"
			}
			bulk, err = probeVPNHealth(health, size)
		}
		if p.ctx.Err() != nil {
			return
		}
		if err == nil {
			failures = 0
			resets = 0
			watch.healthy(p.downloaded.Load())
			hopEventLogger("VPN health OK small_ms=%d bulk_ms=%d", small.Milliseconds(), bulk.Milliseconds())
		} else {
			failures++
			reset := failures >= 2
			if p.recovery {
				p.discardHealth(conn, health)
				reset = watch.failed(p.downloaded.Load())
				failures = watch.failures
				if failures == 0 {
					hopEventLogger("VPN session preserved: user download progressed despite failed health probe")
				}
			}
			if p.steady {
				p.ports.pauseAfterHealthFailure(p.throughput)
			}
			hopEventLogger("VPN health FAILED stage=%s consecutive=%d native_rx=%d error=%v", stage, failures, conn.ConnectionStats().PacketsReceived, err)
			if reset {
				resets++
				failures = 0
				watch.healthy(p.downloaded.Load())
				p.mu.Lock()
				if p.conn == conn {
					hopEventLogger("VPN runtime reset reason=data_probe_failed cooldown_s=%d", min(30, 5*resets))
					p.closeLocked()
					p.notBefore = time.Now().Add(time.Duration(min(30, 5*resets)) * time.Second)
				}
				p.mu.Unlock()
				timer.Reset(time.Duration(min(30, 5*resets)) * time.Second)
				continue
			}
		}
		interval := 5 * time.Second
		if p.steady {
			interval = 15 * time.Second
		}
		if p.recovery && err != nil {
			interval = 2 * time.Second
		}
		timer.Reset(interval)
	}
}
