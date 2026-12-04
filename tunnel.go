package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	probeRequest   byte = 1
	connectRequest byte = 2
	replyOK        byte = 0
	replyFailed    byte = 1
	probeSize           = 32
	setupTimeout        = 12 * time.Second
)

func validEndpoint(addr string, loopbackOnly bool) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("expected host:port: %w", err)
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 || !validHost(host) {
		return "", fmt.Errorf("invalid host or port in %q", addr)
	}
	if loopbackOnly && !net.ParseIP(host).IsLoopback() {
		return "", fmt.Errorf("SSH target must be an IPv4 or IPv6 loopback address")
	}
	return host, nil
}

func serve(ctx context.Context, listen, target, pki string) error {
	if _, err := validEndpoint(target, true); err != nil {
		return err
	}
	tlsConfig, err := loadTLS(pki, "")
	if err != nil {
		return fmt.Errorf("load server credentials: %w", err)
	}
	listener, err := quic.ListenAddr(listen, tlsConfig, &quic.Config{
		MaxIncomingStreams: 1, MaxIncomingUniStreams: -1,
		HandshakeIdleTimeout: setupTimeout, MaxIdleTimeout: 75 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("listen on UDP %s: %w", listen, err)
	}
	log.Printf("Translator listening on UDP %s, SSH target %s", listener.Addr(), target)
	return acceptSessions(ctx, listener, target)
}

func acceptSessions(ctx context.Context, listener *quic.Listener, target string) error {
	ctx, cancel := context.WithCancel(ctx)
	var active sync.WaitGroup
	defer func() {
		cancel()
		listener.Close()
		active.Wait()
	}()

	slots := make(chan struct{}, 32)
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept QUIC connection: %w", err)
		}
		select {
		case slots <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { <-slots }()

				if err := serveSession(ctx, conn, target); err != nil && ctx.Err() == nil {
					log.Printf("session %s: %v", conn.RemoteAddr(), err)
				}
			}()
		default:
			conn.CloseWithError(1, "server busy")
		}
	}
}

func serveSession(ctx context.Context, conn *quic.Conn, target string) error {
	defer conn.CloseWithError(0, "")
	stop := context.AfterFunc(ctx, func() { conn.CloseWithError(0, "server stopped") })
	defer stop()
	wait, cancel := context.WithTimeout(conn.Context(), setupTimeout)
	stream, err := conn.AcceptStream(wait)
	cancel()
	if err != nil {
		return err
	}

	stream.SetDeadline(time.Now().Add(setupTimeout))
	var command [1]byte
	if _, err := io.ReadFull(stream, command[:]); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	switch command[0] {
	case probeRequest:
		var reply [1 + probeSize]byte
		if _, err := io.ReadFull(stream, reply[1:]); err != nil {
			return fmt.Errorf("read probe: %w", err)
		}
		if _, err := stream.Write(reply[:]); err != nil {
			return fmt.Errorf("write probe: %w", err)
		}
		stream.Close()
	case connectRequest:
		if err := forwardSSH(conn.Context(), stream, target); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown request")
	}

	// Give the client time to receive the stream's final data before closing QUIC.
	finish, cancel := context.WithTimeout(conn.Context(), setupTimeout)
	defer cancel()
	<-finish.Done()
	return nil
}

func forwardSSH(ctx context.Context, stream *quic.Stream, target string) error {
	dialer := net.Dialer{Timeout: 4 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		if _, writeErr := stream.Write([]byte{replyFailed}); writeErr == nil {
			stream.Close()
			// A connection close could discard the status before the client reads it.
			finish, cancel := context.WithTimeout(ctx, 3*time.Second)
			<-finish.Done()
			cancel()
		}
		return fmt.Errorf("connect to local SSH server: %w", err)
	}
	tcp := upstream.(*net.TCPConn)
	defer tcp.Close()
	stop := context.AfterFunc(ctx, func() { tcp.Close() })
	defer stop()
	if _, err := stream.Write([]byte{replyOK}); err != nil {
		return fmt.Errorf("write SSH status: %w", err)
	}
	stream.SetDeadline(time.Time{})

	upload := make(chan error, 1)
	go func() {
		_, err := io.Copy(tcp, stream)
		if err == nil {
			err = tcp.CloseWrite()
		}
		if err != nil {
			tcp.Close()
		}
		upload <- err
	}()
	_, downloadErr := io.Copy(stream, tcp)
	if downloadErr == nil {
		downloadErr = stream.Close()
	} else {
		stream.CancelRead(1)
	}
	uploadErr := <-upload
	if ctx.Err() != nil {
		return nil
	}
	if downloadErr != nil {
		return fmt.Errorf("send SSH response: %w", downloadErr)
	}
	if uploadErr != nil {
		return fmt.Errorf("receive SSH data: %w", uploadErr)
	}
	return nil
}

func dial(ctx context.Context, addr, pki string) (*quic.Conn, error) {
	host, err := validEndpoint(addr, false)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := loadTLS(pki, host)
	if err != nil {
		return nil, fmt.Errorf("load client credentials: %w", err)
	}
	conn, err := quic.DialAddr(ctx, addr, tlsConfig, &quic.Config{
		MaxIncomingStreams: -1, MaxIncomingUniStreams: -1,
		HandshakeIdleTimeout: setupTimeout, MaxIdleTimeout: 75 * time.Second, KeepAlivePeriod: 15 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake with %s: %w", addr, err)
	}
	return conn, nil
}

func probe(ctx context.Context, addr, pki string) error {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	start := time.Now()
	conn, err := dial(ctx, addr, pki)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	handshake := time.Since(start)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	var request, reply [1 + probeSize]byte
	request[0] = probeRequest
	if _, err := rand.Read(request[1:]); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	start = time.Now()
	if _, err := stream.Write(request[:]); err != nil {
		return fmt.Errorf("send UDP probe: %w", err)
	}
	if _, err := io.ReadFull(stream, reply[:]); err != nil {
		return fmt.Errorf("read UDP probe: %w", err)
	}
	if reply[0] != replyOK || !bytes.Equal(request[1:], reply[1:]) {
		return fmt.Errorf("unexpected probe response")
	}
	fmt.Printf("OK %s | QUIC setup %s | round trip %s\n", addr, handshake.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
	return nil
}

func beginSSH(ctx context.Context, conn *quic.Conn) (*quic.Stream, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	if _, err := stream.Write([]byte{connectRequest}); err != nil {
		return nil, fmt.Errorf("send SSH request: %w", err)
	}
	var response [1]byte
	if _, err := io.ReadFull(stream, response[:]); err != nil {
		return nil, fmt.Errorf("read SSH status: %w", err)
	}
	if response[0] != replyOK {
		return nil, fmt.Errorf("VPS could not connect to its local SSH server")
	}
	stream.SetDeadline(time.Time{})
	return stream, nil
}

func connect(ctx context.Context, addr, pki string) error {
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	conn, err := dial(setup, addr, pki)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	stop := context.AfterFunc(ctx, func() { conn.CloseWithError(0, "") })
	defer stop()
	stream, err := beginSSH(setup, conn)
	if err != nil {
		return err
	}
	cancel()

	go func() {
		if _, err := io.Copy(stream, os.Stdin); err != nil {
			stream.CancelWrite(1)
		} else {
			stream.Close()
		}
	}()
	_, err = io.Copy(os.Stdout, stream)
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("SSH stream: %w", err)
	}
	return nil
}
