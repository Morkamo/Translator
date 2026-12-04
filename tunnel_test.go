package main

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestQUICForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pki := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(pki, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := createPKI(pki, "127.0.0.1"); err == nil {
		t.Fatal("init must reject an existing credential directory")
	}
	serverTLS, err := loadTLS(filepath.Join(pki, "server"), "")
	if err != nil {
		t.Fatal(err)
	}
	clientPKI := filepath.Join(pki, "client")
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()

	const banner = "SSH-2.0-Test\r\n"
	upstreamResult := make(chan error, 1)
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			upstreamResult <- err
			return
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		if _, err := io.WriteString(conn, banner); err != nil {
			upstreamResult <- err
			return
		}
		request, err := io.ReadAll(conn)
		if err == nil {
			_, err = conn.Write(request)
		}
		upstreamResult <- err
	}()

	udp, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{
		MaxIncomingStreams: 1, MaxIncomingUniStreams: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	serverResult := make(chan error, 1)
	go func() { serverResult <- acceptSessions(ctx, udp, tcp.Addr().String()) }()
	defer func() {
		cancel()
		if err := <-serverResult; err != nil {
			t.Error(err)
		}
	}()
	address := udp.Addr().String()

	t.Run("probe", func(t *testing.T) {
		if err := probe(ctx, address, clientPKI); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("client-cert-required", func(t *testing.T) {
		unauthorized, err := loadTLS(clientPKI, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		unauthorized.Certificates = nil
		testCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(testCtx, address, unauthorized, nil)
		if err == nil {
			defer conn.CloseWithError(0, "")
			if _, err := beginSSH(testCtx, conn); err == nil {
				t.Fatal("server granted access without a client certificate")
			}
		}
	})
	t.Run("server-name-verified", func(t *testing.T) {
		config, err := loadTLS(clientPKI, "different.example")
		if err != nil {
			t.Fatal(err)
		}
		testCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(testCtx, address, config, nil)
		if err == nil {
			conn.CloseWithError(0, "")
			t.Fatal("client accepted a server certificate for a different name")
		}
	})
	t.Run("server-first-and-half-close", func(t *testing.T) {
		conn, err := dial(ctx, address, clientPKI)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		stream, err := beginSSH(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		stream.SetDeadline(deadline)
		buf := make([]byte, len(banner))
		if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != banner {
			t.Fatalf("server banner = %q, err = %v", buf, err)
		}
		message := strings.Repeat("translator\x00", 20000)
		if _, err := io.WriteString(stream, message); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(stream)
		if err != nil || string(reply) != message {
			t.Fatalf("forwarded reply: %d bytes, error = %v", len(reply), err)
		}
		if err := <-upstreamResult; err != nil {
			t.Fatal(err)
		}
	})
}

func TestServerTargetRequiresLoopback(t *testing.T) {
	for _, invalid := range []string{"203.0.113.12:22", "localhost:22", "127.0.0.1:0"} {
		if _, err := validEndpoint(invalid, true); err == nil {
			t.Errorf("accepted target %q", invalid)
		}
	}
	for _, valid := range []string{"127.0.0.1:22", "[::1]:22"} {
		if _, err := validEndpoint(valid, true); err != nil {
			t.Errorf("rejected target %q: %v", valid, err)
		}
	}
}
