package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"github.com/quic-go/quic-go"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMeasurementTransports(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pki")
	if err := createPKI(root, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadTLS(filepath.Join(root, "server"), "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.NextProtos = []string{"h2", "http/1.1"}
	key := [32]byte{1, 2, 3, 4, 5}
	if err := os.WriteFile(filepath.Join(root, "client", "obfs.key"), key[:], 0600); err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"https", "tls", "quic", "quic-obfs", "quic-hop", "quic-hop-fixed"} {
		t.Run(transport, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(root, "client", "obfs.key"), key[:], 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var addr string
			switch transport {
			case "https":
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.ProtoMajor == 1 {
						http.NewResponseController(w).EnableFullDuplex()
					}
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					if err := receiveMeasure(ctx, httpDuplex{r.Body, flushWriter{w}}, r.RemoteAddr); err != nil {
						t.Error(err)
					}
				}))
				srv.TLS = cfg.Clone()
				srv.EnableHTTP2 = true
				srv.StartTLS()
				defer srv.Close()
				addr = srv.Listener.Addr().String()
			case "tls":
				listener, e := tls.Listen("tcp", "127.0.0.1:0", cfg.Clone())
				if e != nil {
					t.Fatal(e)
				}
				defer listener.Close()
				addr = listener.Addr().String()
				go func() {
					for {
						c, e := listener.Accept()
						if e != nil {
							return
						}
						go func(c net.Conn) {
							defer c.Close()
							c.SetDeadline(time.Now().Add(10 * time.Second))
							if e := receiveMeasure(ctx, c, c.RemoteAddr().String()); e != nil {
								t.Error(e)
							}
						}(c)
					}
				}()
			case "quic", "quic-obfs", "quic-hop", "quic-hop-fixed":
				qc := cfg.Clone()
				qc.NextProtos = []string{"translator-measure/1"}
				pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				defer pc.Close()
				if transport == "quic-obfs" {
					pc = &salamanderConn{PacketConn: pc, key: key}
				}
				var hop *hopServerConn
				if transport == "quic-hop" || transport == "quic-hop-fixed" {
					hop, e = newHopServer(pc, key)
					if e != nil {
						t.Fatal(e)
					}
					pc = hop
				}
				listener, e := quic.Listen(pc, qc, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
				if e != nil {
					t.Fatal(e)
				}
				defer listener.Close()
				addr = listener.Addr().String()
				go func() {
					for {
						c, e := listener.Accept(ctx)
						if e != nil {
							return
						}
						go func() {
							defer c.CloseWithError(0, "")
							s, e := c.AcceptStream(ctx)
							if e != nil {
								return
							}
							var stats []func() *hopStats
							if hop != nil {
								stats = append(stats, func() *hopStats { return hop.statsFor(c.RemoteAddr()) })
							}
							if e = receiveMeasure(ctx, s, c.RemoteAddr().String(), stats...); e != nil {
								t.Error(e)
							}
							s.Close()
							<-c.Context().Done()
						}()
					}
				}()
			}
			for _, direction := range []string{"up", "down"} {
				out := filepath.Join(t.TempDir(), "result.jsonl")
				request := measureRequest{ID: direction, Direction: direction, Bytes: 262144, Chunk: 1024}
				if err := runMeasurement(ctx, addr, filepath.Join(root, "client"), transport, "", out, request); err != nil {
					t.Fatal(err)
				}
				f, e := os.Open(out)
				if e != nil {
					t.Fatal(e)
				}
				var result measureResult
				e = json.NewDecoder(f).Decode(&result)
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
				if result.Server.Bytes != request.Bytes || result.Server.Peer == "" {
					t.Fatal("missing server receipt")
				}
				if transport == "quic-hop" && direction == "up" && (result.Hop == nil || result.Hop.Rotations < 1 || result.Server.Hop == nil || result.Server.Hop.Rotations < 1) {
					t.Fatal("source-port rotation not confirmed at both ends")
				}
			}
			if transport == "quic-obfs" {
				wrong := key
				wrong[0] ^= 1
				if err := os.WriteFile(filepath.Join(root, "client", "obfs.key"), wrong[:], 0600); err != nil {
					t.Fatal(err)
				}
				short, stop := context.WithTimeout(ctx, 500*time.Millisecond)
				defer stop()
				if err := runMeasurement(short, addr, filepath.Join(root, "client"), transport, "", "", measureRequest{ID: "wrong-key", Direction: "up", Bytes: 1024, Chunk: 1024}); err == nil {
					t.Fatal("wrong obfuscation key accepted")
				}
			}
		})
	}
}

func TestMeasureTruncatedPayload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() { done <- receiveMeasure(ctx, b, "test") }()
	if err := writeFrame(a, measureRequest{ID: "truncated", Direction: "up", Bytes: 100, Chunk: 10}); err != nil {
		t.Fatal(err)
	}
	var reply measureReply
	if err := readFrame(a, &reply); err != nil {
		t.Fatal(err)
	}
	a.Write([]byte("short"))
	a.Close()
	if err := <-done; err != io.ErrUnexpectedEOF {
		t.Fatalf("got %v", err)
	}
}
