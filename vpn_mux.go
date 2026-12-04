package main

import (
	"context"
	"fmt"
	"github.com/quic-go/quic-go"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const vpnParallel = 256
const vpnALPN = "translator-vpn/1"

func vpnConfig() *quic.Config {
	return &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIncomingStreams: vpnParallel + 1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: 15 * time.Second, MaxIdleTimeout: 75 * time.Second, KeepAlivePeriod: 10 * time.Second, InitialStreamReceiveWindow: 128 << 10, MaxStreamReceiveWindow: 512 << 10, InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 8 << 20}
}

func serveVPN(ctx context.Context, listen, target, pki string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := validEndpoint(target, true); err != nil {
		return err
	}
	tlsCfg, err := loadTLS(pki, "")
	if err != nil {
		return err
	}
	tlsCfg.NextProtos = []string{vpnALPN}
	key, err := loadObfsKey(pki)
	if err != nil {
		return err
	}
	raw, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	pc, err := newHopServer(raw, key)
	if err != nil {
		raw.Close()
		return err
	}
	pc.wireDiag = true
	pc.tupleAudit = newVPNTupleAudit()
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	wire := newVPNPacketPump(pc, 1024)
	wire.report("server", hopEventLogger, func() string {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		var ok, missing, token, revoked uint64
		for _, peer := range pc.peers {
			ok += peer.stats.ActivationOK
			missing += peer.stats.ActivationMissing
			token += peer.stats.ActivationTokenMismatch
			revoked += peer.stats.ActivationRevoked
		}
		return fmt.Sprintf("activation_ok=%d missing=%d token_mismatch=%d revoked=%d wire_echo_rx=%d wire_echo_tx=%d %s", ok, missing, token, revoked, pc.echoRx.Load(), pc.echoTx.Load(), pc.tupleAudit.summary())
	})
	defer wire.Close()
	listener, err := quic.Listen(wire, tlsCfg, vpnConfig())
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("VPN server multiplexed listen=%s target=%s streams=%d", listen, target, vpnParallel)
	var wg sync.WaitGroup
	defer func() { cancel(); pc.Close(); listener.Close(); wg.Wait() }()
	slots := make(chan struct{}, 16)
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			conn.CloseWithError(0, "")
			return nil
		}
		wg.Add(1)
		go func() { defer wg.Done(); defer func() { <-slots }(); serveVPNConnection(ctx, conn, target) }()
	}
}
func serveVPNConnection(ctx context.Context, conn *quic.Conn, target string) {
	defer conn.CloseWithError(0, "")
	stop := context.AfterFunc(ctx, func() { conn.CloseWithError(0, "") })
	defer stop()
	var wg sync.WaitGroup
	defer func() { conn.CloseWithError(0, ""); wg.Wait() }()
	slots := make(chan struct{}, vpnParallel+1)
	for {
		select {
		case slots <- struct{}{}:
		case <-conn.Context().Done():
			return
		case <-ctx.Done():
			return
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			<-slots
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer stream.CancelRead(0)
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(15 * time.Second))
			var command [1]byte
			if _, err := io.ReadFull(stream, command[:]); err != nil {
				stream.CancelWrite(1)
				return
			}
			if command[0] == probeRequest {
				serveVPNHealth(stream)
				return
			}
			if command[0] != connectRequest {
				stream.CancelWrite(1)
				return
			}
			if err := forwardVPN(conn.Context(), stream, target); err != nil {
				stream.CancelWrite(1)
				hopEventLogger("VPN stream %d: %v", stream.StreamID(), err)
			}
		}()
	}
}

type vpnPool struct {
	ctx              context.Context
	addr, pki, iface string
	mu               sync.Mutex
	conn             *quic.Conn
	health           *quic.Stream
	notBefore        time.Time
	pc               *hopClientConn
	cancel           context.CancelFunc
	dials            atomic.Int64
	ports            *vpnPortQuarantine
	steady           bool
	capacity         bool
	throughput       bool
	buffered         bool
	recovery         bool
	downloaded       atomic.Uint64
	uploaded         atomic.Uint64
	active           atomic.Int64
}

func (p *vpnPool) closeLocked() {
	if p.cancel != nil {
		p.cancel()
	}
	if p.pc != nil {
		p.pc.Close()
	}
	if p.conn != nil {
		p.conn.CloseWithError(0, "")
	}
	p.conn = nil
	p.health = nil
	p.pc = nil
	p.cancel = nil
}
func (p *vpnPool) Close() { p.mu.Lock(); defer p.mu.Unlock(); p.closeLocked() }
func (p *vpnPool) get(ctx context.Context) (*quic.Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return nil, p.ctx.Err()
	}
	if p.conn != nil && p.conn.Context().Err() == nil {
		return p.conn, nil
	}
	if wait := time.Until(p.notBefore); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.ctx.Done():
			return nil, p.ctx.Err()
		}
	}
	p.closeLocked()
	host, err := validEndpoint(p.addr, false)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := loadTLS(p.pki, host)
	if err != nil {
		return nil, err
	}
	tlsCfg.NextProtos = []string{vpnALPN}
	key, err := loadObfsKey(p.pki)
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr("udp4", p.addr)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(p.ctx)
	factory := func() (net.PacketConn, error) { return measureUDP(life, p.iface) }
	if p.buffered {
		factory = func() (net.PacketConn, error) { return measureFreshUDP(life, p.iface) }
	}
	if p.ports != nil {
		base := factory
		factory = func() (net.PacketConn, error) { return p.ports.allocate(life, p.addr, base) }
	}
	pc, err := newHopClientMode(life, key, remote, 3000, factory, true, p.steady, p.capacity, p.throughput, p.buffered, p.recovery)
	if err != nil {
		cancel()
		return nil, err
	}
	pc.setLogger(hopEventLogger)
	wire := newVPNPacketPump(pc, 1024)
	wire.report("client", hopEventLogger, func() string {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		return fmt.Sprintf("probe_rx=%d activation_rx=%d bad_token=%d port_history=%d %s", pc.stats.ProbeReplies, pc.stats.ActivationReplies, pc.stats.ActivationBadToken, len(pc.history), p.ports.summary())
	})
	stopWire := context.AfterFunc(life, func() { wire.Close() })
	// Dial can wait for its writer to exit. The outer pooled writer waits
	// for ready paths, so the setup deadline must also cancel that writer.
	stopHandshake := context.AfterFunc(ctx, cancel)
	conn, err := quic.Dial(ctx, wire, remote, tlsCfg, vpnConfig())
	stopHandshake()
	if err != nil {
		cancel()
		pc.Close()
		return nil, err
	}
	health, err := openVPNHealth(ctx, conn)
	if err == nil && p.recovery {
		// A connected QUIC control channel is not yet a working data path.
		deadline, _ := ctx.Deadline()
		for _, size := range []int{32, 4096} {
			limit := 3 * time.Second
			if !deadline.IsZero() {
				limit = min(limit, time.Until(deadline))
			}
			if limit <= 0 {
				err = context.DeadlineExceeded
				break
			}
			if _, err = probeVPNHealthTimeout(health, size, limit); err != nil {
				break
			}
		}
	}
	if err != nil {
		cancel()
		wire.Close()
		stopWire()
		conn.CloseWithError(1, "health setup failed")
		return nil, err
	}
	p.health = health
	p.conn, p.pc, p.cancel = conn, pc, func() { cancel(); wire.Close(); stopWire() }
	log.Printf("VPN shared session established generation=%d", p.dials.Add(1))
	return conn, nil
}
func beginVPN(ctx context.Context, conn *quic.Conn) (stream *quic.Stream, err error) {
	stream, err = conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	opened := stream
	defer func() {
		if err != nil {
			opened.CancelRead(1)
			opened.CancelWrite(1)
		}
	}()
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	if _, err = stream.Write([]byte{connectRequest}); err != nil {
		return nil, err
	}
	var reply [1]byte
	if _, err = io.ReadFull(stream, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != replyOK {
		return nil, fmt.Errorf("VPN target connection rejected")
	}
	stream.SetDeadline(time.Time{})
	return stream, nil
}

type vpnQueued struct {
	tcp      *net.TCPConn
	deadline time.Time
}

func listenVPN(ctx context.Context, listen, addr, pki, iface string) error {
	if _, err := validEndpoint(listen, true); err != nil {
		return err
	}
	if _, err := validEndpoint(addr, false); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	return runVPNListener(ctx, ln, addr, pki, iface, nil)
}
func runVPNListener(ctx context.Context, ln net.Listener, addr, pki, iface string, observe func(*vpnPool)) error {
	ctx, cancel := context.WithCancel(ctx)
	pool := &vpnPool{ctx: ctx, addr: addr, pki: pki, iface: iface}
	if observe != nil {
		observe(pool)
	}
	go pool.maintain()
	stop := context.AfterFunc(ctx, func() { ln.Close(); pool.Close() })
	defer stop()
	queue := make(chan vpnQueued, 128)
	var wg sync.WaitGroup
	for i := 0; i < vpnParallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range queue {
				func() {
					defer item.tcp.Close()
					if ctx.Err() != nil {
						return
					}
					setup, done := context.WithDeadline(ctx, item.deadline)
					conn, err := pool.get(setup)
					var stream *quic.Stream
					if err == nil {
						stream, err = beginVPN(setup, conn)
					}
					done()
					if err != nil {
						hopEventLogger("VPN queued connection: %v", err)
						return
					}
					item.tcp.SetDeadline(time.Time{})
					item.tcp.SetNoDelay(true)
					n := pool.active.Add(1)
					hopEventLogger("VPN stream opened id=%d active=%d queued=%d", stream.StreamID(), n, len(queue))
					defer func() {
						stream.CancelRead(0)
						stream.Close()
						hopEventLogger("VPN stream closed id=%d active=%d", stream.StreamID(), pool.active.Add(-1))
					}()
					if err := relayVPN(ctx, item.tcp, stream, &pool.downloaded, &pool.uploaded); err != nil && ctx.Err() == nil {
						hopEventLogger("VPN stream %d: %v", stream.StreamID(), err)
					}
				}()
			}
		}()
	}
	defer func() { cancel(); ln.Close(); pool.Close(); close(queue); wg.Wait() }()
	log.Printf("VPN LOCAL LISTENER: listener=%s shared-session=true active-limit=%d queue-limit=%d; waiting for VPS connection", ln.Addr(), vpnParallel, cap(queue))
	for {
		tcp, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		deadline := time.Now().Add(30 * time.Second)
		tcp.SetDeadline(deadline)
		item := vpnQueued{tcp.(*net.TCPConn), deadline}
		select {
		case queue <- item:
		case <-ctx.Done():
			tcp.Close()
			return nil
		}
	}
}
func runVPNCommand(ctx context.Context, server bool, args []string) error {
	flags := newVPNFlags(server)
	if err := flags.flags.Parse(args); err != nil {
		return err
	}
	if flags.flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if *flags.recovery {
		if *flags.buffered {
			return fmt.Errorf("recovery and buffered modes are mutually exclusive")
		}
		*flags.throughput = true
	}
	if *flags.buffered {
		*flags.throughput = true
	}
	if *flags.throughput {
		*flags.capacity = true
	}
	if *flags.capacity {
		*flags.steady = true
	}
	if *flags.logFile != "" {
		f, err := openBoundedLog(*flags.logFile, 2<<20)
		if err != nil {
			return err
		}
		defer f.Close()
		log.SetOutput(io.MultiWriter(os.Stderr, f))
		hopEventLogger = log.New(f, "", log.LstdFlags).Printf
	}
	if server {
		return serveVPN(ctx, *flags.listen, *flags.target, *flags.pki)
	}
	if *flags.portState == "" {
		return fmt.Errorf("listen-vpn requires -port-state inside the project directory")
	}
	if _, err := validEndpoint(*flags.listen, true); err != nil {
		return err
	}
	if _, err := validEndpoint(*flags.server, false); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", *flags.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	ttl := 3 * time.Minute
	if *flags.steady {
		ttl = 330 * time.Second
	}
	ports, err := openVPNPortQuarantine(*flags.portState, ttl)
	if err != nil {
		return err
	}
	defer ports.Close()
	if *flags.steady {
		ports.enableSteady()
		if *flags.throughput {
			ports.enableThroughput()
			if *flags.recovery {
				log.Printf("RECOVERY: reserve=24 preparing_max=8 ready_age=3s max_new=40/s isolated_health=true verified_startup=true OS_source_ports=true")
			} else if *flags.buffered {
				log.Printf("BUFFERED: reserve=32 preparing_max=12 ready_age=3s lease=30s max_new=40/s window_budget=12000/340s random_source_ports=true")
			} else {
				log.Printf("THROUGHPUT EXPERIMENT: download target=256KiB/s (not measured); reserve=16 lease=30s max_new=40/s window_budget=12000/340s")
			}
		} else {
			log.Printf("STEADY: reserve=4 lease=30s max_new=6/s window_budget=1800/340s")
		}
	}
	if *flags.capacity {
		log.Printf("CAPACITY: server_credit=12000 client_uplink=3000; flow creation limits unchanged")
	}
	log.Printf("VPN port quarantine: ttl=%ds retained=%d (persists across restarts)", int(ttl.Seconds()), len(ports.used))
	return runVPNListener(ctx, ln, *flags.server, *flags.pki, *flags.iface, func(p *vpnPool) {
		p.ports = ports
		p.steady = *flags.steady
		p.capacity = *flags.capacity
		p.throughput = *flags.throughput
		p.buffered = *flags.buffered
		p.recovery = *flags.recovery
	})
}
