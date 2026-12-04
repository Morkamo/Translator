package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/blake2b"
)

// Salamander's packet format from the Hysteria 2 specification. This layer
// conceals QUIC headers; authentication and encryption remain QUIC/mTLS's job.
type salamanderConn struct {
	net.PacketConn
	key [32]byte
}

func (c *salamanderConn) SetReadBuffer(size int) error {
	if socket, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return socket.SetReadBuffer(size)
	}
	return fmt.Errorf("underlying socket cannot set receive buffer")
}
func (c *salamanderConn) SetWriteBuffer(size int) error {
	if socket, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return socket.SetWriteBuffer(size)
	}
	return fmt.Errorf("underlying socket cannot set send buffer")
}

var obfsReadBuffers = sync.Pool{New: func() any { return make([]byte, 65535) }}

func loadObfsKey(pki string) ([32]byte, error) {
	var key [32]byte
	data, err := os.ReadFile(filepath.Join(pki, "obfs.key"))
	if err != nil {
		return key, err
	}
	if len(data) != len(key) {
		return key, fmt.Errorf("obfs.key must contain exactly 32 raw bytes")
	}
	copy(key[:], data)
	return key, nil
}

func maskPacket(payload []byte, key [32]byte, salt []byte) {
	var input [40]byte
	copy(input[:32], key[:])
	copy(input[32:], salt)
	mask := blake2b.Sum256(input[:])
	for i := range payload {
		payload[i] ^= mask[i%len(mask)]
	}
}

func (c *salamanderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	packet := make([]byte, len(p)+8)
	if _, err := io.ReadFull(rand.Reader, packet[:8]); err != nil {
		return 0, err
	}
	copy(packet[8:], p)
	maskPacket(packet[8:], c.key, packet[:8])
	n, err := c.PacketConn.WriteTo(packet, addr)
	if err != nil {
		return 0, err
	}
	if n != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *salamanderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	// Read the complete outer datagram even when the caller provides a smaller
	// payload buffer. Oversized datagrams are discarded, never truncated into QUIC.
	packet := obfsReadBuffers.Get().([]byte)
	defer obfsReadBuffers.Put(packet)
	for {
		n, addr, err := c.PacketConn.ReadFrom(packet)
		if err != nil {
			return 0, addr, err
		}
		if n <= 8 || n-8 > len(p) {
			continue
		}
		maskPacket(packet[8:n], c.key, packet[:8])
		return copy(p, packet[8:n]), addr, nil
	}
}

func runUDPMeasureServer(ctx context.Context, pki, listen string, obfuscated, hopping bool) error {
	cfg, err := loadTLS(pki, "")
	if err != nil {
		return err
	}
	cfg.NextProtos = []string{"translator-measure/1"}
	var key [32]byte
	if obfuscated || hopping {
		key, err = loadObfsKey(pki)
		if err != nil {
			return err
		}
	}
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	defer pc.Close()
	var hop *hopServerConn
	if hopping {
		hop, err = newHopServer(pc, key)
		if err != nil {
			return err
		}
		pc = hop
	} else if obfuscated {
		pc = &salamanderConn{PacketConn: pc, key: key}
	}
	listener, err := quic.Listen(pc, cfg, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true,
		MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, MaxIdleTimeout: 60 * time.Second})
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); listener.Close(); workers.Wait() }()
	slots := make(chan struct{}, 8)
	log.Printf("UDP measurement listening on %s, Salamander=%v, hopping-envelope=%v", listen, obfuscated, hopping)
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
		default:
			conn.CloseWithError(1, "busy")
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer conn.CloseWithError(0, "")
			wait, stop := context.WithTimeout(ctx, 120*time.Second)
			defer stop()
			stream, err := conn.AcceptStream(wait)
			if err != nil {
				return
			}
			stream.SetDeadline(time.Now().Add(120 * time.Second))
			var stats []func() *hopStats
			if hop != nil {
				stats = append(stats, func() *hopStats { return hop.statsFor(conn.RemoteAddr()) })
			}
			if err = receiveMeasure(wait, stream, conn.RemoteAddr().String(), stats...); err != nil {
				log.Printf("UDP %s: %v", conn.RemoteAddr(), err)
				return
			}
			stream.Close()
			select {
			case <-conn.Context().Done():
			case <-wait.Done():
			}
		}()
	}
}
