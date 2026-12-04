package main

import (
	"encoding/binary"
	"net"
	"time"
)

const poolCredit = 6000
const poolWidth = 64
const poolLease = 3 * time.Second

func (c *hopClientConn) downCeiling() int {
	if c.capacity {
		return 10800
	}
	return 4800
}

func (c *hopClientConn) pathLease() time.Duration {
	if c.steady {
		return 30 * time.Second
	}
	return poolLease
}
func (c *hopClientConn) reserveWidth() int {
	if c.recovery {
		return 24
	}
	if c.buffered {
		return 32
	}
	if c.throughput {
		return 16
	}
	if c.steady {
		return 4
	}
	return poolWidth
}

// Readiness only proves the initial exchange. Missing downlink packets can
// hide exhausted server credit from the client. Never leave a faster pool
// entirely filled by old "ready" paths until their 30-second drain lease.
// Keep the advertised lease unchanged so unacknowledged retirement is safe.
func (c *hopClientConn) poolUseExpired(s *hopSocket, now time.Time) bool {
	if now.Sub(s.created) >= c.pathLease() {
		return true
	}
	if c.throughput {
		if !s.poolReady {
			return now.Sub(s.created) >= c.poolPreparationTimeout()
		}
		readyAt := s.readyAt
		if readyAt.IsZero() {
			readyAt = s.created
		}
		use := 2 * time.Second
		if c.buffered || c.recovery {
			use = 3 * time.Second
		}
		return now.Sub(readyAt) >= use
	}
	return false
}

func (c *hopClientConn) poolPreparationTimeout() time.Duration {
	return min(2*time.Second, max(time.Second, 4*c.recoveryLocked()))
}

func (c *hopClientConn) poolCanPrepare(ready, pending int) bool {
	limit := 8
	if c.buffered {
		limit = 12
	}
	if c.throughput && pending >= limit {
		return false
	}
	return ready+pending < c.reserveWidth()
}

type creditPath struct {
	addr             net.Addr
	token            uint64
	remaining        int
	limit            int
	granted, revoked bool
	expires          time.Time
}

// Registration and revocation are idempotent. A delayed activation must never
// resurrect an already revoked tuple, even if revocation arrived first.
func (c *hopServerConn) registerCreditLocked(p *hopPeer, addr net.Addr, kind byte, data []byte) bool {
	now := time.Now()
	kept := p.paths[:0]
	for _, path := range p.paths {
		if now.Before(path.expires) {
			kept = append(kept, path)
		}
	}
	p.paths = kept
	token := binary.BigEndian.Uint64(data)
	for _, path := range p.paths {
		if path.addr.String() != addr.String() {
			continue
		}
		if kind == 2 && !path.granted && !path.revoked {
			path.token = token
		}
		if path.token != token {
			if kind == 4 {
				p.stats.ActivationTokenMismatch++
			}
			return false
		}
		switch kind {
		case 5:
			path.revoked = true
			path.remaining = 0
			return true
		case 4:
			if path.revoked {
				p.stats.ActivationRevoked++
				return false
			}
			if !path.granted {
				path.granted = true
				path.remaining = path.limit
				if path.remaining == 0 {
					path.remaining = poolCredit
				}
				p.pooled = true
			}
			p.stats.ActivationOK++
			return true
		}
		return false
	}
	if kind == 4 {
		p.stats.ActivationMissing++
	}
	if kind == 2 && len(p.paths) < 4096 {
		lease := poolLease
		if len(data) >= 9 && data[8] == 30 {
			lease = 30 * time.Second
		}
		limit := poolCredit
		if len(data) == 10 && data[8] == 30 && data[9] == 12 {
			limit = 12000
		}
		p.paths = append(p.paths, &creditPath{addr: addr, token: token, expires: now.Add(lease), limit: limit})
	}
	return false
}

func (c *hopServerConn) creditDestinationLocked(p *hopPeer, n int) (net.Addr, error) {
	for {

		now := time.Now()
		for _, path := range p.paths {
			if !path.revoked && now.Before(path.expires) && path.remaining >= n {
				path.remaining -= n
				if path.remaining < 1265 {
					path.remaining = 0
				}
				noteEndpoint(&p.stats, path.addr.String())
				return path.addr, nil
			}
		}

		c.mu.Unlock()
		select {
		case <-c.closed:
			c.mu.Lock()
			return nil, net.ErrClosed
		case <-time.After(2 * time.Millisecond):
		}
		c.mu.Lock()
		if time.Since(p.seen) > 10*time.Second {
			return nil, &net.OpError{Op: "write", Net: "udp", Err: timeoutError{}}
		}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "path credit timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (c *hopServerConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

func (c *hopClientConn) poolTokenLocked(s *hopSocket, kind byte) error {
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], s.probeToken)
	_, err := c.writeSocketLocked(s, token[:], kind)
	if err == nil {
		s.lastControl = time.Now()
	}
	return err
}
func (c *hopClientConn) retirePoolLocked(s *hopSocket, now time.Time) {
	if !s.retired.IsZero() {
		return
	}
	s.retired = now
	if !s.validated.IsZero() {
		_ = c.poolTokenLocked(s, 5)
	}
}
func (s *hopSocket) poolCanClose(now time.Time, drain time.Duration) bool {
	if s.retired.IsZero() {
		return false
	}
	if !s.revokeAck.IsZero() {
		return now.Sub(s.revokeAck) >= drain
	}
	// If the revoke or its ACK was lost, keep receiving until the server's
	// original lease has ended plus a conservative in-flight allowance.
	lease := s.lease
	if lease == 0 {
		lease = poolLease
	}
	return now.After(s.created.Add(lease + drain))
}
func (c *hopClientConn) sendPoolLocked(data []byte, kind byte) (int, error) {
	for {
		if c.closed {
			return 0, net.ErrClosed
		}
		if !c.writeDeadline.IsZero() && time.Now().After(c.writeDeadline) {
			return 0, timeoutError{}
		}
		now := time.Now()
		for _, s := range c.sockets {
			if !s.poolReady || !s.retired.IsZero() || c.poolUseExpired(s, now) {
				continue
			}
			if s.spent-s.downBytes+len(data)+65 >= 3000 {
				c.retirePoolLocked(s, now)
				continue
			}
			n, err := c.writeSocketLocked(s, data, kind)
			if err == nil {
				noteEndpoint(&c.stats, s.pc.LocalAddr().String())
				if 3000-(s.spent-s.downBytes) < 1265 {
					c.retirePoolLocked(s, now)
				}
			}
			return n, err
		}
		c.mu.Unlock()
		select {
		case <-c.ctx.Done():
			c.mu.Lock()
			return 0, net.ErrClosed
		case <-time.After(2 * time.Millisecond):
		}
		c.mu.Lock()
	}
}

func (c *hopClientConn) managePool() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	lastLog := time.Now()
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		now := time.Now()
		ready, pending := 0, 0
		drain := max(500*time.Millisecond, c.recoveryLocked())
		for i := 0; i < len(c.sockets); {
			s := c.sockets[i]
			if s.retired.IsZero() && (s.downBytes >= c.downCeiling() || s.spent-s.downBytes >= 2600 || c.poolUseExpired(s, now)) {
				c.retirePoolLocked(s, now)
			}
			if !s.retired.IsZero() {
				// No activation was attempted: the server cannot send data
				// on this tuple, so it needs no 30-second data drain.
				unused := c.throughput && !s.advertised && !s.poolReady
				if unused || s.poolCanClose(now, drain) {
					s.pc.Close()
					c.sockets = append(c.sockets[:i], c.sockets[i+1:]...)
					continue
				}
				if s.revokeAck.IsZero() && !s.validated.IsZero() && now.Sub(s.lastControl) >= c.recoveryLocked() {
					_ = c.poolTokenLocked(s, 5)
				}
			} else {
				if s.poolReady {
					ready++
				} else {
					pending++
				}
				if !s.validated.IsZero() {
					if !s.poolReady && (!s.advertised || now.Sub(s.lastControl) >= c.recoveryLocked()) {
						// Even an uncertain send error must retain the drain:
						// activation may already have reached the server.
						if c.throughput {
							s.advertised = true
						}
						if c.poolTokenLocked(s, 4) == nil {
							s.advertised = true
						}
					}
				} else if s.probeAt.IsZero() || now.Sub(s.probeAt) > c.recoveryLocked() {
					_ = c.controlLocked(s, 2)
				}
			}
			i++
		}
		for c.poolCanPrepare(ready, pending) && len(c.sockets) < 512 {
			s, err := c.newSocketLocked()
			if err != nil {
				break
			}
			_ = c.controlLocked(s, 2)
			pending++
		}
		if c.event != nil && now.Sub(lastLog) >= 10*time.Second {
			ready, preparing, draining, unconfirmed := 0, 0, 0, 0
			for _, s := range c.sockets {
				if !s.retired.IsZero() {
					draining++
					if s.revokeAck.IsZero() {
						unconfirmed++
					}
				} else if s.poolReady {
					ready++
				} else {
					preparing++
				}
			}
			c.event("pool status sockets=%d ready=%d draining=%d revokePending=%d UDP_RTT=%.0fms min=%.0fms droppedLogs=%d preparing=%d", len(c.sockets), ready, draining, unconfirmed, c.stats.RTTMillis, c.stats.RTTMinMillis, c.stats.DroppedEvents, preparing)
			lastLog = now
		}
		c.mu.Unlock()
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
