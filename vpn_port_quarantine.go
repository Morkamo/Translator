package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// The journal belongs to the VPN listener, not a QUIC generation. Never fall
// back to an old tuple on exhaustion or a journal error. It contains no keys.
type vpnPortQuarantine struct {
	mu                            sync.Mutex
	file                          *os.File
	lock                          io.Closer
	path                          string
	ttl                           time.Duration
	used                          map[string]int64
	now                           func() time.Time
	accepted, rejected, exhausted uint64
	writes                        int
	retryAfter                    time.Time
	limited                       bool
	throttled                     uint64
	rateInterval                  time.Duration
	maxRetained                   int
}
type vpnPortRecord struct {
	Tuple string `json:"tuple"`
	Until int64  `json:"until"`
}

func openVPNPortQuarantine(path string, ttl time.Duration) (*vpnPortQuarantine, error) {
	q := &vpnPortQuarantine{path: path, ttl: ttl, used: map[string]int64{}, now: time.Now}
	lock, err := lockVPNPortJournal(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock port quarantine: %w", err)
	}
	q.lock = lock
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()
	f, err := os.Open(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			var r vpnPortRecord
			if err = json.Unmarshal(scan.Bytes(), &r); err != nil {
				break
			}
			if r.Tuple == "" || r.Until <= 0 {
				err = fmt.Errorf("invalid quarantine record")
				break
			}
			q.used[r.Tuple] = max(q.used[r.Tuple], r.Until)
		}
		if err == nil {
			err = scan.Err()
		}
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("read port quarantine (not cleared): %w", err)
		}
	}
	if err = q.compactLocked(); err != nil {
		return nil, err
	}
	ready = true
	return q, nil
}
func (q *vpnPortQuarantine) compactLocked() error {
	now := q.now().UnixMilli()
	for key, until := range q.used {
		if until <= now {
			delete(q.used, key)
		}
	}
	tmp := q.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for key, until := range q.used {
		if err = enc.Encode(vpnPortRecord{key, until}); err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if q.file != nil {
		q.file.Close()
		q.file = nil
	}
	if err = os.Rename(tmp, q.path); err != nil {
		return err
	}
	q.file, err = os.OpenFile(q.path, os.O_APPEND|os.O_WRONLY, 0600)
	q.writes = 0
	return err
}
func (q *vpnPortQuarantine) claim(key string) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.file == nil {
		return false, fmt.Errorf("port quarantine journal unavailable")
	}
	if q.used[key] > q.now().UnixMilli() {
		q.rejected++
		return false, nil
	}
	// Extra ten seconds cover the short lifetime of a live hop after its
	// allocation, including abrupt process termination.
	until := q.now().Add(q.ttl + 10*time.Second).UnixMilli()
	if err := json.NewEncoder(q.file).Encode(vpnPortRecord{key, until}); err != nil {
		return false, err
	}
	q.used[key] = until
	q.accepted++
	if q.limited {
		q.retryAfter = q.now().Add(q.allocationInterval())
	}
	q.writes++
	if q.writes >= 4096 {
		if err := q.compactLocked(); err != nil {
			return false, err
		}
	}
	return true, nil
}
func (q *vpnPortQuarantine) allocate(ctx context.Context, endpoint string, factory func() (net.PacketConn, error)) (net.PacketConn, error) {
	q.mu.Lock()
	if q.limited {
		now := q.now().UnixMilli()
		for key, until := range q.used {
			if until <= now {
				delete(q.used, key)
			}
		}
		if len(q.used) >= q.retainedLimit() && !q.now().Before(q.retryAfter) {
			q.retryAfter = q.now().Add(time.Second)
		}
	}
	backoff := q.now().Before(q.retryAfter)
	if backoff {
		q.throttled++
	}
	q.mu.Unlock()
	if backoff {
		return nil, fmt.Errorf("source-port quarantine: allocation backoff; waiting for fresh ports")
	}
	for i := 0; i < 256; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pc, err := factory()
		if err != nil {
			return nil, err
		}
		ok, err := q.claim(endpoint + "|" + pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			return nil, err
		}
		if ok {
			return pc, nil
		}
		pc.Close()
	}
	q.mu.Lock()
	q.exhausted++
	q.retryAfter = q.now().Add(time.Second)
	q.mu.Unlock()
	return nil, fmt.Errorf("source-port quarantine: no fresh port after 256 attempts; old ports will not be reused")
}
func (q *vpnPortQuarantine) summary() string {
	if q == nil {
		return "quarantine=disabled"
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return fmt.Sprintf("quarantine_ports=%d fresh=%d reuse_rejected=%d exhausted=%d throttled=%d", len(q.used), q.accepted, q.rejected, q.exhausted, q.throttled)
}
func (q *vpnPortQuarantine) enableSteady() {
	q.enableGovernor(time.Second/6, 1800)
}
func (q *vpnPortQuarantine) enableThroughput() {
	q.enableGovernor(time.Second/40, 12000)
}
func (q *vpnPortQuarantine) allocationInterval() time.Duration {
	if q.rateInterval > 0 {
		return q.rateInterval
	}
	return time.Second / 6
}
func (q *vpnPortQuarantine) retainedLimit() int {
	if q.maxRetained > 0 {
		return q.maxRetained
	}
	return 1800
}
func (q *vpnPortQuarantine) enableGovernor(interval time.Duration, retained int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.limited = true
	q.rateInterval = interval
	q.maxRetained = retained
	for _, until := range q.used {
		created := time.UnixMilli(until).Add(-q.ttl - 10*time.Second)
		q.retryAfter = maxTime(q.retryAfter, created.Add(interval))
	}
}
func maxTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}
func (q *vpnPortQuarantine) pauseSteady() {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.limited {
		q.retryAfter = maxTime(q.retryAfter, q.now().Add(time.Minute))
	}
}

// The throughput mode already bounds allocations by rate, retained tuples
// and quarantine. Pausing all allocations on a health failure prevents the
// fresh paths needed for recovery, and a second failure extends that pause.
// Preserve the historical checkpoint policy in the legacy mode only.
func (q *vpnPortQuarantine) pauseAfterHealthFailure(throughput bool) {
	if !throughput {
		q.pauseSteady()
	}
}
func (q *vpnPortQuarantine) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	defer func() {
		if q.lock != nil {
			q.lock.Close()
			q.lock = nil
		}
	}()
	if q.file == nil {
		return nil
	}
	err := q.file.Sync()
	if e := q.file.Close(); err == nil {
		err = e
	}
	q.file = nil
	return err
}
