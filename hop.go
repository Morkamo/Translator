package main

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// A diagnostic envelope, not a production VPN protocol. QUIC sees a stable
// logical peer. Authenticated outer packets can arrive from new source ports.
// Independent random XChaCha nonces hide the session ID on the wire.
const hopHeader = 25

var hopClientAD = []byte("Translator-Hop-v1/client")
var hopServerAD = []byte("Translator-Hop-v1/server")

type hopStats struct {
	ProbeReplies, ActivationReplies, ActivationBadToken                         uint64
	ActivationOK, ActivationMissing, ActivationTokenMismatch, ActivationRevoked uint64
	Rotations                                                                   int
	WireSent                                                                    uint64
	WireReceived                                                                uint64
	FirstEndpoint                                                               string
	LastEndpoint                                                                string
	Endpoints                                                                   []string
	PreparedSwitches                                                            int
	RecoverySwitches                                                            int
	RTTMillis                                                                   float64
	RecoveryMillis                                                              int64
	RTTMinMillis                                                                float64
	ProcessingMaxMillis                                                         float64
	SocketOpenMaxMillis                                                         float64
	SendMaxMillis                                                               float64
	DroppedEvents                                                               int
}
type replayWindow struct {
	highest uint64
	bits    [128]uint64
}

func (w *replayWindow) accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > w.highest {
		delta := seq - w.highest
		if delta >= 8192 {
			w.bits = [128]uint64{}
		} else {
			for n := w.highest + 1; n <= seq; n++ {
				w.bits[(n%8192)/64] &^= uint64(1) << (n % 64)
			}
		}
		w.highest = seq
	}
	delta := w.highest - seq
	index, mask := (seq%8192)/64, uint64(1)<<(seq%64)
	if delta >= 8192 || w.bits[index]&mask != 0 {
		return false
	}
	w.bits[index] |= mask
	return true
}
func sealHop(a cipher.AEAD, id [16]byte, seq uint64, kind byte, data, ad []byte) ([]byte, error) {
	nonce := make([]byte, a.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	body := make([]byte, hopHeader+len(data))
	copy(body, id[:])
	binary.BigEndian.PutUint64(body[16:24], seq)
	body[24] = kind
	copy(body[25:], data)
	return a.Seal(nonce, nonce, body, ad), nil
}
func openHop(a cipher.AEAD, packet, ad []byte) ([16]byte, uint64, byte, []byte, error) {
	var id [16]byte
	if len(packet) < a.NonceSize()+a.Overhead()+hopHeader {
		return id, 0, 0, nil, fmt.Errorf("short envelope")
	}
	body, err := a.Open(nil, packet[:a.NonceSize()], packet[a.NonceSize():], ad)
	if err != nil {
		return id, 0, 0, nil, err
	}
	copy(id[:], body[:16])
	seq := binary.BigEndian.Uint64(body[16:24])
	kind := body[24]
	validControl := ((kind == 8 || kind == 9) && len(body) >= hopHeader+32 && len(body) <= hopHeader+1400) || kind == 0 || (kind == 1 && (len(body) == hopHeader || len(body) == hopHeader+8 || len(body) == hopHeader+24)) || ((kind == 2 || kind == 3 || kind == 4 || kind == 5 || kind == 6 || kind == 7) && len(body) == hopHeader+8)
	validControl = validControl || (kind == 2 && len(body) == hopHeader+9 && body[hopHeader+8] == 30)
	validControl = validControl || (kind == 2 && len(body) == hopHeader+10 && body[hopHeader+8] == 30 && body[hopHeader+9] == 12)
	if seq == 0 || !validControl {
		return id, 0, 0, nil, fmt.Errorf("invalid envelope")
	}
	return id, seq, kind, body[25:], nil
}
func copyHopStats(s hopStats) *hopStats {
	s.Endpoints = append([]string(nil), s.Endpoints...)
	return &s
}
func noteEndpoint(s *hopStats, addr string) {
	if s.FirstEndpoint == "" {
		s.FirstEndpoint = addr
	} else if s.LastEndpoint != addr {
		s.Rotations++
	}
	s.LastEndpoint = addr
	if len(s.Endpoints) < 16 && (len(s.Endpoints) == 0 || s.Endpoints[len(s.Endpoints)-1] != addr) {
		s.Endpoints = append(s.Endpoints, addr)
	}
}
func tuneHopSocket(pc net.PacketConn) {
	if c, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
		_ = c.SetReadBuffer(2 << 20)
	}
	if c, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
		_ = c.SetWriteBuffer(2 << 20)
	}
}

type hopAddr struct {
	id    [16]byte
	first string
}

func (a *hopAddr) Network() string { return "udp" }
func (a *hopAddr) String() string  { return a.first }

type hopPeer struct {
	logical                *hopAddr
	actual                 net.Addr
	seen                   time.Time
	receive                replayWindow
	send                   uint64
	stats                  hopStats
	routeSeq               uint64
	pathSent, pathReceived uint64
	paths                  []*creditPath
	pooled                 bool
}
type hopServerConn struct {
	net.PacketConn
	aead           cipher.AEAD
	mu             sync.Mutex
	peers          map[[16]byte]*hopPeer
	closed         chan struct{}
	closeOnce      sync.Once
	wireDiag       bool
	echoRx, echoTx atomic.Uint64
	tupleAudit     *vpnTupleAudit
}

func newHopServer(pc net.PacketConn, key [32]byte) (*hopServerConn, error) {
	a, e := chacha20poly1305.NewX(key[:])
	if e != nil {
		return nil, e
	}
	tuneHopSocket(pc)
	return &hopServerConn{PacketConn: pc, aead: a, peers: make(map[[16]byte]*hopPeer), closed: make(chan struct{})}, nil
}
func (c *hopServerConn) SetReadBuffer(n int) error {
	return c.PacketConn.(interface{ SetReadBuffer(int) error }).SetReadBuffer(n)
}
func (c *hopServerConn) SetWriteBuffer(n int) error {
	return c.PacketConn.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(n)
}
func (c *hopServerConn) statsFor(addr net.Addr) *hopStats {
	a, ok := addr.(*hopAddr)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.peers[a.id]
	if p == nil {
		return nil
	}
	return copyHopStats(p.stats)
}
func (c *hopServerConn) ReadFrom(out []byte) (int, net.Addr, error) {
	packet := obfsReadBuffers.Get().([]byte)
	defer obfsReadBuffers.Put(packet)
	for {
		n, addr, e := c.PacketConn.ReadFrom(packet)
		if e != nil {
			return 0, addr, e
		}
		id, seq, kind, data, e := openHop(c.aead, packet[:n], hopClientAD)
		if e == nil && c.tupleAudit != nil {
			c.tupleAudit.record(addr.String(), id, n, false)
		}
		if e == nil && kind == 8 && c.wireDiag {
			c.echoRx.Add(1)
			reply, err := sealHop(c.aead, id, seq, 9, data, hopServerAD)
			if err == nil {
				if n, err := c.PacketConn.WriteTo(reply, addr); err == nil && n == len(reply) {
					c.echoTx.Add(1)
					if c.tupleAudit != nil {
						c.tupleAudit.record(addr.String(), id, n, true)
					}
				}
			}
			continue
		}
		if e != nil || len(data) > len(out) || kind == 8 || kind == 9 || kind == 3 || kind == 6 || kind == 7 || (kind == 1 && len(data) == 24) {
			continue
		}
		c.mu.Lock()
		p := c.peers[id]
		if p == nil {
			now := time.Now()
			for k, v := range c.peers {
				if now.Sub(v.seen) > 2*time.Minute {
					delete(c.peers, k)
				}
			}
			if len(c.peers) >= 32 {
				c.mu.Unlock()
				continue
			}
			p = &hopPeer{logical: &hopAddr{id: id, first: addr.String()}}
			c.peers[id] = p
		}
		if !p.receive.accept(seq) {
			c.mu.Unlock()
			continue
		}
		p.seen = time.Now()
		p.stats.WireReceived += uint64(n)
		ack := false
		if kind == 2 || kind == 4 || kind == 5 {
			ack = c.registerCreditLocked(p, addr, kind, data)
		}
		if kind != 2 && kind != 4 && kind != 5 && seq > p.routeSeq {
			if p.actual == nil || p.actual.String() != addr.String() {
				p.pathSent = 0
				p.pathReceived = 0
			}
			p.routeSeq = seq
			p.actual = addr
			noteEndpoint(&p.stats, addr.String())
		}
		if kind != 2 && p.actual != nil && p.actual.String() == addr.String() {
			p.pathReceived += uint64(n)
		}
		var pong []byte
		if kind == 1 && len(data) == 8 {
			pong = make([]byte, 24)
			copy(pong, data)
			binary.BigEndian.PutUint64(pong[8:16], p.pathSent)
			binary.BigEndian.PutUint64(pong[16:24], p.pathReceived)
		} else {
			pong = data
		}
		logical := p.logical
		c.mu.Unlock()
		if kind == 4 || kind == 5 {
			if ack {
				replyKind := byte(7)
				if kind == 5 {
					replyKind = 6
				}
				_, _ = c.sendTo(data, logical, replyKind, addr)
			}
			continue
		}
		if kind == 1 {
			_, _ = c.sendTo(pong, logical, 1, addr)
			continue
		}
		if kind == 2 {
			_, _ = c.sendTo(data[:8], logical, 3, addr)
			continue
		}
		return copy(out, data), logical, nil
	}
}
func (c *hopServerConn) send(data []byte, addr net.Addr, kind byte) (int, error) {
	return c.sendTo(data, addr, kind, nil)
}
func (c *hopServerConn) sendTo(data []byte, addr net.Addr, kind byte, override net.Addr) (int, error) {
	a, ok := addr.(*hopAddr)
	if !ok {
		return 0, fmt.Errorf("unknown logical peer")
	}
	c.mu.Lock()
	p := c.peers[a.id]
	if p == nil || (p.actual == nil && override == nil) {
		c.mu.Unlock()
		return 0, fmt.Errorf("expired logical peer")
	}
	p.send++
	seq := p.send
	actual := p.actual
	if kind == 0 && p.pooled {
		var err error
		actual, err = c.creditDestinationLocked(p, len(data)+65)
		if err != nil {
			c.mu.Unlock()
			return 0, err
		}
	}
	if override != nil {
		actual = override
	}
	c.mu.Unlock()
	packet, e := sealHop(c.aead, a.id, seq, kind, data, hopServerAD)
	if e != nil {
		return 0, e
	}
	n, e := c.PacketConn.WriteTo(packet, actual)
	if e == nil && n != len(packet) {
		e = io.ErrShortWrite
	}
	if e == nil {
		if c.tupleAudit != nil {
			c.tupleAudit.record(actual.String(), a.id, n, true)
		}
		c.mu.Lock()
		p.stats.WireSent += uint64(n)
		if p.actual != nil && actual.String() == p.actual.String() {
			p.pathSent += uint64(n)
		}
		c.mu.Unlock()
		return len(data), nil
	}
	return 0, e
}
func (c *hopServerConn) WriteTo(p []byte, a net.Addr) (int, error) { return c.send(p, a, 0) }

type hopSocket struct {
	lease           time.Duration
	pc              net.PacketConn
	spent           int
	sentPackets     int
	receivedPackets int
	standby         bool
	validated       time.Time
	created         time.Time
	lastReply       time.Time
	lastControl     time.Time
	probeAt         time.Time
	probeToken      uint64
	probeKind       byte
	advertised      bool
	downBytes       int
	retired         time.Time
	poolReady       bool
	readyAt         time.Time
	revokeAck       time.Time
}
type hopRead struct{ data []byte }
type hopClientConn struct {
	steady                      bool
	capacity                    bool
	throughput                  bool
	buffered                    bool
	recovery                    bool
	ctx                         context.Context
	cancel                      context.CancelFunc
	aead                        cipher.AEAD
	id                          [16]byte
	remote                      net.Addr
	factory                     func() (net.PacketConn, error)
	budget                      int
	fast                        bool
	mu                          sync.Mutex
	sockets                     []*hopSocket
	current                     *hopSocket
	seq                         uint64
	replay                      replayWindow
	stats                       hopStats
	used                        map[string]bool
	history                     []string
	historyNext                 int
	wake                        chan struct{}
	lastReceived                time.Time
	srtt, rttvar                time.Duration
	token                       uint64
	event                       func(string, ...any)
	initial                     net.Addr
	closed                      bool
	readDeadline, writeDeadline time.Time
	changed                     chan struct{}
	rx                          chan hopRead
	wg                          sync.WaitGroup
}

func newHopClient(ctx context.Context, key [32]byte, remote net.Addr, budget int, factory func() (net.PacketConn, error)) (*hopClientConn, error) {
	return newHopClientMode(ctx, key, remote, budget, factory, false)
}
func newHopClientMode(ctx context.Context, key [32]byte, remote net.Addr, budget int, factory func() (net.PacketConn, error), fast bool, steady ...bool) (*hopClientConn, error) {
	a, e := chacha20poly1305.NewX(key[:])
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(ctx)
	c := &hopClientConn{ctx: ctx, cancel: cancel, aead: a, remote: remote, budget: budget, fast: fast, factory: factory, used: make(map[string]bool), changed: make(chan struct{}), rx: make(chan hopRead, 256), wake: make(chan struct{}, 1), lastReceived: time.Now()}
	c.steady = len(steady) > 0 && steady[0]
	c.capacity = len(steady) > 1 && steady[1]
	c.throughput = len(steady) > 2 && steady[2]
	c.buffered = len(steady) > 3 && steady[3]
	c.recovery = len(steady) > 4 && steady[4]
	c.steady = c.steady || c.capacity
	if _, e = io.ReadFull(rand.Reader, c.id[:]); e != nil {
		cancel()
		return nil, e
	}
	c.mu.Lock()
	e = c.rotateLocked("initial")
	if e == nil {
		c.initial = c.current.pc.LocalAddr()
	}
	c.mu.Unlock()
	if e != nil {
		cancel()
		return nil, e
	}
	c.wg.Add(1)
	go c.managePaths()
	return c, nil
}
func (c *hopClientConn) newSocketLocked() (*hopSocket, error) {
	started := time.Now()
	var pc net.PacketConn
	var e error
	for i := 0; i < 16; i++ {
		pc, e = c.factory()
		if e != nil {
			return nil, e
		}
		if !c.used[pc.LocalAddr().String()] {
			break
		}
		pc.Close()
		pc = nil
	}
	if pc == nil {
		return nil, fmt.Errorf("could not allocate a fresh source port")
	}
	tuneHopSocket(pc)
	if !c.writeDeadline.IsZero() {
		pc.SetWriteDeadline(c.writeDeadline)
	}
	if c.fast {
		if b, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
			_ = b.SetReadBuffer(64 << 10)
		}
		if b, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
			_ = b.SetWriteBuffer(64 << 10)
		}
	}
	name := pc.LocalAddr().String()
	if len(c.history) < 4096 {
		c.history = append(c.history, name)
	} else {
		delete(c.used, c.history[c.historyNext])
		c.history[c.historyNext] = name
		c.historyNext = (c.historyNext + 1) % 4096
	}
	c.used[name] = true
	s := &hopSocket{pc: pc, created: time.Now(), standby: true}
	s.lease = c.pathLease()
	c.sockets = append(c.sockets, s)
	for !c.fast && len(c.sockets) > 8 {
		index := -1
		for i, old := range c.sockets {
			if old != c.current && !old.standby {
				index = i
				break
			}
		}
		if index < 0 {
			for i, old := range c.sockets {
				if old != c.current && old != s {
					index = i
					break
				}
			}
		}
		if index < 0 {
			break
		}
		c.sockets[index].pc.Close()
		c.sockets = append(c.sockets[:index], c.sockets[index+1:]...)
	}
	c.wg.Add(1)
	go c.readSocket(s)
	c.stats.SocketOpenMaxMillis = max(c.stats.SocketOpenMaxMillis, float64(time.Since(started))/float64(time.Millisecond))
	return s, nil
}
func (c *hopClientConn) readSocket(s *hopSocket) {
	defer c.wg.Done()
	size := 65535
	if c.fast {
		size = 2048
	}
	packet := make([]byte, size)
	for {
		n, addr, e := s.pc.ReadFrom(packet)
		receivedAt := time.Now()
		if e != nil {
			return
		}
		if addr.String() != c.remote.String() {
			continue
		}
		id, seq, kind, data, e := openHop(c.aead, packet[:n], hopServerAD)
		if e != nil || id != c.id {
			continue
		}
		c.mu.Lock()
		if !c.replay.accept(seq) {
			c.mu.Unlock()
			continue
		}
		s.spent += n
		s.receivedPackets++
		if kind == 0 {
			s.downBytes += n
		}
		c.stats.WireReceived += uint64(n)
		c.lastReceived = time.Now()
		c.receivedControlLocked(s, kind, data, receivedAt)
		if s == c.current && c.budget > 0 && s.spent >= c.budget {
			select {
			case c.wake <- struct{}{}:
			default:
			}
		}
		c.mu.Unlock()
		if kind != 0 {
			continue
		}
		select {
		case c.rx <- hopRead{data: data}:
		case <-c.ctx.Done():
			return
		}
	}
}
func (c *hopClientConn) send(data []byte, addr net.Addr, kind byte) (int, error) {
	if addr.String() != c.remote.String() {
		return 0, fmt.Errorf("unexpected UDP destination")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if !c.fast && c.budget > 0 && c.current.spent >= c.budget {
		if e := c.rotateLocked("budget"); e != nil {
			return 0, e
		}
	}
	if c.fast {
		return c.sendPoolLocked(data, kind)
	}
	return c.writeSocketLocked(c.current, data, kind)
}
func (c *hopClientConn) WriteTo(p []byte, a net.Addr) (int, error) { return c.send(p, a, 0) }
func (c *hopClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		deadline := c.readDeadline
		changed := c.changed
		c.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case packet := <-c.rx:
			if timer != nil {
				timer.Stop()
			}
			if len(packet.data) > len(p) {
				continue
			}
			return copy(p, packet.data), c.remote, nil
		}
	}
}
func (c *hopClientConn) LocalAddr() net.Addr { return c.initial }
func (c *hopClientConn) snapshot() *hopStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return copyHopStats(c.stats)
}
func (c *hopClientConn) SetReadBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sockets {
		if x, ok := s.pc.(interface{ SetReadBuffer(int) error }); ok {
			if e := x.SetReadBuffer(n); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *hopClientConn) SetWriteBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sockets {
		if x, ok := s.pc.(interface{ SetWriteBuffer(int) error }); ok {
			if e := x.SetWriteBuffer(n); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *hopClientConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}
func (c *hopClientConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	for _, s := range c.sockets {
		if e := s.pc.SetWriteDeadline(t); e != nil {
			return e
		}
	}
	return nil
}
func (c *hopClientConn) SetDeadline(t time.Time) error {
	if e := c.SetReadDeadline(t); e != nil {
		return e
	}
	return c.SetWriteDeadline(t)
}
func (c *hopClientConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.cancel()
	for _, s := range c.sockets {
		s.pc.Close()
	}
	c.mu.Unlock()
	c.wg.Wait()
	return nil
}
