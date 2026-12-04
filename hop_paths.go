package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

func (c *hopClientConn) recoveryLocked() time.Duration {
	if c.srtt == 0 {
		return time.Second
	}
	return min(2*time.Second, max(350*time.Millisecond, c.srtt+4*c.rttvar+100*time.Millisecond))
}

// Measure an unanswered request's age, not the age of the previous reply.
// The latter includes the heartbeat scheduling interval and can expire while
// a healthy current request is still in flight.
func (s *hopSocket) unansweredProbeExpired(now time.Time, timeout time.Duration) bool {
	return s.probeKind == 1 && !s.probeAt.IsZero() && now.Sub(s.probeAt) > timeout && s.lastReply.Before(s.probeAt)
}
func (c *hopClientConn) observeRTTLocked(sample time.Duration) {
	if sample <= 0 || sample > 10*time.Second {
		return
	}
	if c.srtt == 0 {
		c.srtt = sample
		c.rttvar = sample / 2
	} else {
		delta := c.srtt - sample
		if delta < 0 {
			delta = -delta
		}
		c.rttvar = (3*c.rttvar + delta) / 4
		c.srtt = (7*c.srtt + sample) / 8
	}
	c.stats.RTTMillis = float64(c.srtt) / float64(time.Millisecond)
	ms := float64(sample) / float64(time.Millisecond)
	if c.stats.RTTMinMillis == 0 || ms < c.stats.RTTMinMillis {
		c.stats.RTTMinMillis = ms
	}
	c.stats.RecoveryMillis = c.recoveryLocked().Milliseconds()
}
func (c *hopClientConn) receivedControlLocked(s *hopSocket, kind byte, data []byte, now time.Time) {
	if kind == 3 {
		c.stats.ProbeReplies++
	}
	if kind == 7 {
		c.stats.ActivationReplies++
		if len(data) == 8 && binary.BigEndian.Uint64(data) != s.probeToken {
			c.stats.ActivationBadToken++
		}
	}
	if c.fast && (kind == 6 || kind == 7) && len(data) == 8 && binary.BigEndian.Uint64(data) == s.probeToken {
		if kind == 6 && s.revokeAck.IsZero() {
			s.revokeAck = now
		}
		if kind == 7 && s.retired.IsZero() {
			if !s.poolReady {
				s.readyAt = now
			}
			s.poolReady = true
		}
		return
	}
	c.stats.ProcessingMaxMillis = max(c.stats.ProcessingMaxMillis, float64(time.Since(now))/float64(time.Millisecond))
	if s == c.current && (kind == 0 || kind == 1) {
		s.lastReply = now
	}
	if (kind != 1 && kind != 3) || len(data) < 8 || s.probeAt.IsZero() {
		return
	}
	if binary.BigEndian.Uint64(data[:8]) != s.probeToken || (kind == 1 && s.probeKind != 1) || (kind == 3 && s.probeKind != 2) {
		return
	}
	c.observeRTTLocked(now.Sub(s.probeAt))
	s.probeAt = time.Time{}
	s.validated = now
	if kind == 1 && len(data) == 24 && s == c.current {
		total := binary.BigEndian.Uint64(data[8:16]) + binary.BigEndian.Uint64(data[16:24])
		if total > uint64(s.spent) {
			s.spent = int(min(total, 16<<20))
		}
	}
}
func (c *hopClientConn) writeSocketLocked(s *hopSocket, data []byte, kind byte) (int, error) {
	c.seq++
	packet, e := sealHop(c.aead, c.id, c.seq, kind, data, hopClientAD)
	if e != nil {
		return 0, e
	}
	started := time.Now()
	n, e := s.pc.WriteTo(packet, c.remote)
	c.stats.SendMaxMillis = max(c.stats.SendMaxMillis, float64(time.Since(started))/float64(time.Millisecond))
	if e == nil && n != len(packet) {
		e = io.ErrShortWrite
	}
	if e == nil {
		s.spent += n
		s.sentPackets++
		c.stats.WireSent += uint64(n)
		return len(data), nil
	}
	return 0, e
}
func (c *hopClientConn) controlLocked(s *hopSocket, kind byte) error {
	c.token++
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], c.token)
	payload := token[:]
	if c.steady && kind == 2 {
		payload = append(payload, 30)
		if c.capacity {
			payload = append(payload, 12)
		}
	}
	started := time.Now()
	if _, err := c.writeSocketLocked(s, payload, kind); err != nil {
		return err
	}
	s.probeToken = c.token
	s.probeKind = kind
	s.probeAt = started
	s.lastControl = s.probeAt
	return nil
}
func (c *hopClientConn) rotateLocked(reason string) error {
	now := time.Now()
	var chosen *hopSocket
	for _, s := range c.sockets {
		if s.standby && !s.validated.IsZero() && now.Sub(s.validated) < 5*time.Second && s.spent < c.budget/2 {
			chosen = s
			break
		}
	}
	prepared := chosen != nil
	if chosen == nil {
		var err error
		chosen, err = c.newSocketLocked()
		if err != nil {
			return err
		}
	}
	old := c.current
	c.current = chosen
	chosen.standby = false
	chosen.lastReply = now
	chosen.lastControl = time.Time{}
	chosen.probeAt = time.Time{}
	noteEndpoint(&c.stats, chosen.pc.LocalAddr().String())
	if old != nil {
		if prepared {
			c.stats.PreparedSwitches++
		}
		if reason == "no-response" {
			c.stats.RecoverySwitches++
		}
		if c.event != nil {
			c.event("hop switch reason=%s prepared=%v UDP_RTT=%.0fms timeout=%dms oldBytes=%d oldTx=%d oldRx=%d oldAge=%dms local=%s", reason, prepared, c.stats.RTTMillis, c.recoveryLocked().Milliseconds(), old.spent, old.sentPackets, old.receivedPackets, time.Since(old.created).Milliseconds(), chosen.pc.LocalAddr())
		}
	}
	return nil
}
func (c *hopClientConn) setLogger(event func(string, ...any)) {
	queue := make(chan string, 128)
	c.mu.Lock()
	c.event = func(format string, args ...any) {
		select {
		case queue <- fmt.Sprintf(format, args...):
		default:
			c.stats.DroppedEvents++
		}
	}
	c.mu.Unlock()
	// An output sink may block (for example console selection). It must never
	// own the transport mutex or be awaited by transport Close.
	go func() {
		for {
			select {
			case <-c.ctx.Done():
				return
			case line := <-queue:
				event("%s", line)
			}
		}
	}()
}
func (c *hopClientConn) managePaths() {
	defer c.wg.Done()
	if c.fast {
		c.managePool()
		return
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	lastLog := time.Now()
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		now := time.Now()
		timeout := c.recoveryLocked()
		if c.budget > 0 {
			if c.current.unansweredProbeExpired(now, timeout) {
				if err := c.rotateLocked("no-response"); err == nil {
					_ = c.controlLocked(c.current, 1)
				}
			}
			if c.current.spent >= c.budget {
				if err := c.rotateLocked("budget"); err == nil {
					_ = c.controlLocked(c.current, 1)
				}
			}
			// Keep two independently verified spare paths; probes never select a route.
			ready := 0
			for i := 0; i < len(c.sockets); {
				s := c.sockets[i]
				if s.standby && (now.Sub(s.created) > 10*time.Second || s.spent >= c.budget/2) {
					s.pc.Close()
					c.sockets = append(c.sockets[:i], c.sockets[i+1:]...)
					continue
				}
				if s.standby {
					ready++
				}
				i++
			}
			for ready < 2 {
				if _, err := c.newSocketLocked(); err != nil {
					break
				}
				ready++
			}
			for _, s := range c.sockets {
				if !s.standby {
					continue
				}
				if !s.probeAt.IsZero() && now.Sub(s.probeAt) < timeout {
					continue
				}
				if now.Sub(s.lastControl) >= time.Second {
					_ = c.controlLocked(s, 2)
				}
			}
		}
		s := c.current
		if (s.probeAt.IsZero() || now.Sub(s.probeAt) > timeout) && now.Sub(s.lastControl) >= 500*time.Millisecond {
			_ = c.controlLocked(s, 1)
		}
		if c.event != nil && now.Sub(lastLog) >= 10*time.Second {
			count := 0
			for _, p := range c.sockets {
				if p.standby && !p.validated.IsZero() {
					count++
				}
			}
			c.event("hop status UDP_RTT=%.0fms min=%.0fms processingMax=%.1fms socketOpenMax=%.1fms sendMax=%.1fms timeout=%dms ready=%d switches=%d prepared=%d recovery=%d droppedLogs=%d", c.stats.RTTMillis, c.stats.RTTMinMillis, c.stats.ProcessingMaxMillis, c.stats.SocketOpenMaxMillis, c.stats.SendMaxMillis, timeout.Milliseconds(), count, c.stats.Rotations, c.stats.PreparedSwitches, c.stats.RecoverySwitches, c.stats.DroppedEvents)
			lastLog = now
		}
		c.mu.Unlock()
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		case <-c.wake:
		}
	}
}
