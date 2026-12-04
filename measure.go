package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const maxMeasureBytes = 1 << 20

type measureRequest struct {
	ID           string
	Direction    string
	Bytes        int
	Chunk        int
	PauseSeconds int
}

type measureReply struct {
	ID     string
	Peer   string
	Bytes  int
	SHA256 string
	Error  string
	Hop    *hopStats `json:",omitempty"`
}

type measureResult struct {
	Time          string
	Transport     string
	ServerAddress string
	Local         string
	Request       measureRequest
	Received      int
	ElapsedMS     int64
	Server        measureReply
	Error         string
	Hop           *hopStats `json:",omitempty"`
}

func measurePayload(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + i/251)
	}
	return data
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func validateMeasure(r measureRequest) error {
	if r.ID == "" || len(r.ID) > 64 || (r.Direction != "up" && r.Direction != "down") ||
		r.Bytes < 1 || r.Bytes > maxMeasureBytes || r.Chunk < 1 || r.Chunk > 16384 ||
		r.PauseSeconds < 0 || r.PauseSeconds > 30 {
		return fmt.Errorf("invalid measurement request")
	}
	return nil
}

func writeFrame(w io.Writer, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(body)))
	if _, err = w.Write(prefix[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func readFrame(r io.Reader, value any) error {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size < 1 || size > 4096 {
		return fmt.Errorf("invalid frame length")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return json.Unmarshal(body, value)
}

func writeChunks(w io.Writer, data []byte, chunk int) error {
	for len(data) > 0 {
		n := min(chunk, len(data))
		written, err := w.Write(data[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func receiveMeasure(ctx context.Context, rw io.ReadWriter, peer string, stats ...func() *hopStats) error {
	var request measureRequest
	if err := readFrame(rw, &request); err != nil {
		return err
	}
	if err := validateMeasure(request); err != nil {
		return err
	}
	reply := measureReply{ID: request.ID, Peer: peer}
	if len(stats) > 0 {
		reply.Hop = stats[0]()
	}
	defer func() { b, _ := json.Marshal(reply); log.Printf("measurement %s", b) }()
	if err := writeFrame(rw, reply); err != nil {
		return err
	}
	timer := time.NewTimer(time.Duration(request.PauseSeconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	data := measurePayload(request.Bytes)
	if request.Direction == "up" {
		got := make([]byte, request.Bytes)
		n, err := io.ReadFull(rw, got)
		reply.Bytes = n
		reply.SHA256 = digest(got[:n])
		if err != nil {
			reply.Error = err.Error()
			return err
		}
		if !bytes.Equal(got, data) {
			reply.Error = "payload mismatch"
		}
	} else {
		if err := writeChunks(rw, data, request.Chunk); err != nil {
			reply.Error = err.Error()
			return err
		}
		reply.Bytes = len(data)
		reply.SHA256 = digest(data)
	}
	if len(stats) > 0 {
		reply.Hop = stats[0]()
	}
	return writeFrame(rw, reply)
}

func performMeasure(ctx context.Context, rw io.ReadWriter, request measureRequest, result *measureResult) error {
	if err := writeFrame(rw, request); err != nil {
		return err
	}
	return exchangeMeasure(ctx, rw, request, result)
}

func exchangeMeasure(ctx context.Context, rw io.ReadWriter, request measureRequest, result *measureResult) error {
	if err := readFrame(rw, &result.Server); err != nil {
		return fmt.Errorf("server greeting: %w", err)
	}
	if result.Server.ID != request.ID {
		return fmt.Errorf("measurement ID mismatch")
	}
	timer := time.NewTimer(time.Duration(request.PauseSeconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	data := measurePayload(request.Bytes)
	if request.Direction == "up" {
		if err := writeChunks(rw, data, request.Chunk); err != nil {
			return err
		}
	} else {
		got := make([]byte, request.Bytes)
		n, err := io.ReadFull(rw, got)
		result.Received = n
		if err != nil {
			return fmt.Errorf("download after %d bytes: %w", n, err)
		}
		if !bytes.Equal(got, data) {
			return fmt.Errorf("download payload mismatch")
		}
	}
	if err := readFrame(rw, &result.Server); err != nil {
		return fmt.Errorf("server receipt: %w", err)
	}
	if result.Server.ID != request.ID || result.Server.Bytes != request.Bytes || result.Server.SHA256 != digest(data) || result.Server.Error != "" {
		return fmt.Errorf("invalid server receipt: %s", result.Server.Error)
	}
	return nil
}

type httpDuplex struct {
	io.Reader
	io.Writer
}

func runMeasureServer(ctx context.Context, pki, host string) error {
	tlsCfg, err := loadTLS(pki, "")
	if err != nil {
		return err
	}
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errors := make(chan error, 3)
	var workers sync.WaitGroup
	var acceptors sync.WaitGroup
	slots := make(chan struct{}, 8)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/measure" {
			http.NotFound(w, r)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy", 503)
			return
		}
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil && r.ProtoMajor == 1 {
			http.Error(w, "duplex unavailable", 500)
			return
		}
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(60 * time.Second))
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60 * time.Second))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if err := receiveMeasure(r.Context(), httpDuplex{Reader: io.LimitReader(r.Body, maxMeasureBytes+4100), Writer: flushWriter{w}}, r.RemoteAddr); err != nil {
			log.Printf("HTTPS %s: %v", r.RemoteAddr, err)
		}
	})
	server := &http.Server{Addr: net.JoinHostPort(host, "443"), TLSConfig: tlsCfg, Handler: handler,
		ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	tcp, err := tls.Listen("tcp", net.JoinHostPort(host, "8443"), tlsCfg.Clone())
	if err != nil {
		return err
	}
	defer tcp.Close()
	quicTLS := tlsCfg.Clone()
	quicTLS.NextProtos = []string{"translator-measure/1"}
	udp, err := quic.ListenAddr(net.JoinHostPort(host, "443"), quicTLS, &quic.Config{
		MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIdleTimeout: 60 * time.Second})
	if err != nil {
		return err
	}
	defer udp.Close()
	go func() { errors <- server.ListenAndServeTLS("", "") }()
	acceptors.Add(2)
	go func() {
		defer acceptors.Done()
		for {
			conn, err := tcp.Accept()
			if err != nil {
				errors <- err
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(60 * time.Second))
				if err := receiveMeasure(ctx, conn, conn.RemoteAddr().String()); err != nil {
					log.Printf("TLS %s: %v", conn.RemoteAddr(), err)
				}
			}()
		}
	}()
	go func() {
		defer acceptors.Done()
		for {
			conn, err := udp.Accept(ctx)
			if err != nil {
				errors <- err
				return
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
				wait, cancel := context.WithTimeout(ctx, 60*time.Second)
				defer cancel()
				stream, err := conn.AcceptStream(wait)
				if err != nil {
					return
				}
				stream.SetDeadline(time.Now().Add(60 * time.Second))
				if err := receiveMeasure(wait, stream, conn.RemoteAddr().String()); err != nil {
					log.Printf("QUIC %s: %v", conn.RemoteAddr(), err)
					return
				}
				stream.Close()
				// Closing QUIC immediately can discard the final unacknowledged receipt.
				select {
				case <-conn.Context().Done():
				case <-wait.Done():
				}
			}()
		}
	}()
	log.Printf("measurement service: HTTPS TCP443, TLS TCP8443, QUIC UDP443")
	select {
	case <-ctx.Done():
		err = nil
	case err = <-errors:
	}
	cancel()
	server.Close()
	tcp.Close()
	udp.Close()
	acceptors.Wait()
	// Accepted sessions have 60 second socket deadlines.
	workers.Wait()
	return err
}

type flushWriter struct{ http.ResponseWriter }

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.ResponseWriter.(http.Flusher).Flush()
	return n, err
}

func runMeasurement(ctx context.Context, addr, pki, transport, iface, out string, request measureRequest) error {
	if err := validateMeasure(request); err != nil {
		return err
	}
	host, err := validEndpoint(addr, false)
	if err != nil {
		return err
	}
	cfg, err := loadTLS(pki, host)
	if err != nil {
		return err
	}
	cfg.NextProtos = []string{"http/1.1"}
	result := measureResult{Time: time.Now().UTC().Format(time.RFC3339), Transport: transport, ServerAddress: addr, Request: request}
	start := time.Now()
	seconds := 25
	if transport == "quic-hop" {
		seconds = 90
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(request.PauseSeconds+seconds)*time.Second)
	defer cancel()
	dialer, err := measureDialer(iface)
	if err != nil {
		return err
	}
	switch transport {
	case "tls":
		raw, dialErr := dialer.DialContext(ctx, "tcp", addr)
		if dialErr != nil {
			err = dialErr
			break
		}
		defer raw.Close()
		result.Local = raw.LocalAddr().String()
		deadline, _ := ctx.Deadline()
		raw.SetDeadline(deadline)
		conn := tls.Client(raw, cfg)
		if err = conn.HandshakeContext(ctx); err != nil {
			break
		}
		err = performMeasure(ctx, conn, request, &result)
	case "https":
		cfg.NextProtos = []string{"h2", "http/1.1"}
		tr := &http.Transport{TLSClientConfig: cfg, Proxy: nil, ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, e := dialer.DialContext(ctx, network, addr)
				if e == nil {
					result.Local = c.LocalAddr().String()
				}
				return c, e
			}}
		defer tr.CloseIdleConnections()
		reader, writer := io.Pipe()
		req, requestErr := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/measure", reader)
		if requestErr != nil {
			err = requestErr
			break
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		// The initial framed request is uploaded while Do waits for response headers.
		ready := make(chan error, 1)
		go func() { ready <- writeFrame(writer, request) }()
		resp, requestErr := (&http.Client{Transport: tr}).Do(req)
		if requestErr != nil {
			reader.CloseWithError(requestErr)
			writer.CloseWithError(requestErr)
			err = requestErr
			<-ready
			break
		}
		if err = <-ready; err != nil {
			resp.Body.Close()
			reader.Close()
			writer.Close()
			break
		}
		if resp.StatusCode != 200 {
			err = fmt.Errorf("HTTP status %d", resp.StatusCode)
			resp.Body.Close()
			reader.Close()
			writer.Close()
			break
		}
		err = exchangeMeasure(ctx, httpDuplex{Reader: resp.Body, Writer: writer}, request, &result)
		writer.Close()
		reader.Close()
		resp.Body.Close()
	case "quic", "quic-obfs", "quic-hop", "quic-hop-fixed":
		cfg.NextProtos = []string{"translator-measure/1"}
		remote, resolveErr := net.ResolveUDPAddr("udp4", addr)
		if resolveErr != nil {
			err = resolveErr
			break
		}
		var hop *hopClientConn
		var pc net.PacketConn
		var packetErr error
		if transport == "quic-hop" || transport == "quic-hop-fixed" {
			key, keyErr := loadObfsKey(pki)
			if keyErr != nil {
				err = keyErr
				break
			}
			budget := 3000
			if transport == "quic-hop-fixed" {
				budget = 0
			}
			hop, packetErr = newHopClient(ctx, key, remote, budget, func() (net.PacketConn, error) { return measureUDP(ctx, iface) })
			if packetErr == nil {
				pc = hop
			}
		} else {
			pc, packetErr = measureUDP(ctx, iface)
		}
		if packetErr != nil {
			err = packetErr
			break
		}
		defer pc.Close()
		if hop != nil {
			defer func() { hop.Close() }()
		}
		if transport == "quic-obfs" {
			key, keyErr := loadObfsKey(pki)
			if keyErr != nil {
				err = keyErr
				break
			}
			pc = &salamanderConn{PacketConn: pc, key: key}
		}
		result.Local = pc.LocalAddr().String()
		conn, dialErr := quic.Dial(ctx, pc, remote, cfg, &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1, MaxIdleTimeout: 60 * time.Second})
		if dialErr != nil {
			err = dialErr
			if hop != nil {
				result.Hop = hop.snapshot()
			}
			break
		}
		defer conn.CloseWithError(0, "")
		stream, streamErr := conn.OpenStreamSync(ctx)
		if streamErr != nil {
			err = streamErr
			break
		}
		deadline, _ := ctx.Deadline()
		stream.SetDeadline(deadline)
		err = performMeasure(ctx, stream, request, &result)
		if hop != nil {
			result.Hop = hop.snapshot()
		}
	default:
		return fmt.Errorf("unknown measurement transport")
	}
	result.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil {
		result.Error = err.Error()
	}
	encoded, _ := json.Marshal(result)
	fmt.Println(string(encoded))
	if out != "" {
		file, fileErr := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if fileErr != nil {
			return fileErr
		}
		_, writeErr := file.Write(append(encoded, '\n'))
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return err
}
