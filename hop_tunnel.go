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

	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

var hopEventLogger = log.Printf

func serveHop(ctx context.Context, listen, target, pki string) error {
	if _, err := validEndpoint(target, true); err != nil {
		return err
	}
	cfg, err := loadTLS(pki, "")
	if err != nil {
		return err
	}
	key, err := loadObfsKey(pki)
	if err != nil {
		return err
	}
	raw, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	defer raw.Close()
	pc, err := newHopServer(raw, key)
	if err != nil {
		return err
	}

	listener, err := quic.Listen(pc, cfg, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, MaxIdleTimeout: 75 * time.Second, KeepAlivePeriod: 10 * time.Second})
	if err != nil {
		return err
	}
	log.Printf("SSH hop server listening on %s; target %s", listener.Addr(), target)
	return acceptSessions(ctx, listener, target)
}

func listenHop(ctx context.Context, listen, addr, pki, iface string) error {
	if _, err := validEndpoint(listen, true); err != nil {
		return fmt.Errorf("local listener: %w", err)
	}
	if _, err := validEndpoint(addr, false); err != nil {
		return err
	}
	if _, err := loadObfsKey(pki); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer func() { cancel(); ln.Close(); workers.Wait() }()
	slots := make(chan struct{}, 8)
	log.Printf("READY: Termius host 127.0.0.1, port %s, user root", fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	log.Printf("VPS %s via interface %q; Ctrl+C stops Translator", addr, iface)
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer raw.Close()
			if err := handleHopLocal(ctx, raw.(*net.TCPConn), addr, pki, iface); err != nil && ctx.Err() == nil {
				log.Printf("SSH session: %v", err)
			}
		}()
	}
}

func handleHopLocal(ctx context.Context, tcp *net.TCPConn, addr, pki, iface string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	setup, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	host, err := validEndpoint(addr, false)
	if err != nil {
		return err
	}
	cfg, err := loadTLS(pki, host)
	if err != nil {
		return err
	}
	key, err := loadObfsKey(pki)
	if err != nil {
		return err
	}
	remote, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	pc, err := newHopClientMode(ctx, key, remote, 3000, func() (net.PacketConn, error) { return measureUDP(ctx, iface) }, true)
	if err != nil {
		return err
	}
	defer pc.Close()
	session := tcp.RemoteAddr()
	event := hopEventLogger
	traceEnabled := os.Getenv("QLOGDIR") != ""
	quicConfig := &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: 15 * time.Second, MaxIdleTimeout: 75 * time.Second, KeepAlivePeriod: 10 * time.Second}
	if traceEnabled {
		quicConfig.Tracer = func(ctx context.Context, isClient bool, id quic.ConnectionID) qlogwriter.Trace {
			event("trace session=%s qlog=%s_client.sqlog", session, id)
			return qlog.DefaultConnectionTracer(ctx, isClient, id)
		}
		pc.setLogger(func(format string, args ...any) {
			event("session=%s %s", session, fmt.Sprintf(format, args...))
		})
	} else {
		pc.setLogger(event)
	}
	conn, err := quic.Dial(setup, pc, remote, cfg, quicConfig)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	shutdown := context.AfterFunc(ctx, func() { conn.CloseWithError(0, ""); tcp.Close() })
	defer shutdown()
	stream, err := beginSSH(setup, conn)
	if err != nil {
		return err
	}
	stop()
	tcp.SetNoDelay(true)
	log.Printf("SSH session connected through %s", addr)
	defer func() {
		s := pc.snapshot()
		log.Printf("SSH session ended; source-port changes=%d; wire sent=%d received=%d", s.Rotations, s.WireSent, s.WireReceived)
	}()
	if !traceEnabled {
		return relayHopTCP(ctx, tcp, stream, nil)
	}
	progress := &relayProgress{}
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			stats := conn.ConnectionStats()
			event("trace session=%s up=%d down=%d quic_rx=%d quic_tx=%d quic_lost=%d quic_rtt=%s cwnd=%d", session, progress.up.Load(), progress.down.Load(), stats.PacketsReceived, stats.PacketsSent, stats.PacketsLost, stats.SmoothedRTT, stats.CongestionWindow)
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	return relayHopTCP(ctx, tcp, stream, progress)
}

type relayProgress struct{ up, down atomic.Uint64 }

type progressWriter struct {
	io.Writer
	count *atomic.Uint64
}

func (w progressWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.count.Add(uint64(n))
	return n, err
}

func relayHopTCP(ctx context.Context, tcp *net.TCPConn, stream *quic.Stream, progress *relayProgress) error {
	stop := context.AfterFunc(ctx, func() { tcp.Close(); stream.CancelRead(1); stream.CancelWrite(1) })
	defer stop()
	var upWriter io.Writer = stream
	var downWriter io.Writer = tcp
	if progress != nil {
		upWriter = progressWriter{stream, &progress.up}
		downWriter = progressWriter{tcp, &progress.down}
	}
	upload := make(chan error, 1)
	go func() {
		_, err := io.Copy(upWriter, tcp)
		if err == nil {
			err = stream.Close()
		} else {
			stream.CancelWrite(1)
			tcp.Close()
		}
		upload <- err
	}()
	_, downErr := io.Copy(downWriter, stream)
	if downErr == nil {
		downErr = tcp.CloseWrite()
	} else {
		tcp.Close()
		stream.CancelRead(1)
	}
	upErr := <-upload
	if ctx.Err() != nil {
		return nil
	}
	if downErr != nil {
		return downErr
	}
	return upErr
}
