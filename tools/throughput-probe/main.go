// A verified HTTPS download through the local VLESS listener. No PC routes
// are changed and no credentials are logged.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type vlessConn struct {
	net.Conn
	response bool
}

func (c *vlessConn) Read(p []byte) (int, error) {
	if !c.response {
		var h [2]byte
		if _, e := io.ReadFull(c.Conn, h[:]); e != nil {
			return 0, e
		}
		if h[0] != 0 {
			return 0, fmt.Errorf("invalid VLESS response")
		}
		if _, e := io.CopyN(io.Discard, c.Conn, int64(h[1])); e != nil {
			return 0, e
		}
		c.response = true
	}
	return c.Conn.Read(p)
}

type counter struct{ n atomic.Int64 }

func (c *counter) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }
func main() {
	profile := flag.String("profile", "VPN-Profile-INCY.txt", "local VLESS URI file")
	local := flag.String("local", "127.0.0.1:10080", "Translator local listener")
	flag.Parse()
	if e := run(*profile, *local); e != nil {
		fmt.Fprintln(os.Stderr, "SPEED PROBE FAILED:", e)
		os.Exit(1)
	}
}
func run(profile, local string) error {
	raw, e := os.ReadFile(profile)
	if e != nil {
		return e
	}
	u, e := url.Parse(strings.TrimSpace(string(raw)))
	if e != nil || u.User == nil {
		return fmt.Errorf("invalid profile")
	}
	id, e := hex.DecodeString(strings.ReplaceAll(u.User.Username(), "-", ""))
	if e != nil || len(id) != 16 {
		return fmt.Errorf("invalid client ID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	tr := &http.Transport{DisableCompression: true, ForceAttemptHTTP2: false}
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil || port != "443" || len(host) > 255 {
			return nil, fmt.Errorf("unexpected HTTPS endpoint")
		}
		c, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", local)
		if e != nil {
			return nil, e
		}
		c.SetDeadline(time.Now().Add(90 * time.Second))
		h := append([]byte{0}, id...)
		h = append(h, 0, 1, 1, 187, 2, byte(len(host)))
		h = append(h, []byte(host)...)
		if _, e = c.Write(h); e != nil {
			c.Close()
			return nil, e
		}
		s := tls.Client(&vlessConn{Conn: c}, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		if e = s.HandshakeContext(ctx); e != nil {
			c.Close()
			return nil, e
		}
		return s, nil
	}
	defer tr.CloseIdleConnections()
	const size = 8 << 20
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down?bytes=8388608", nil)
	req.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	res, e := (&http.Client{Transport: tr}).Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("download HTTP %d", res.StatusCode)
	}
	count := &counter{}
	done := make(chan struct{})
	defer close(done)
	go func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				fmt.Printf("DOWNLOAD progress bytes=%d elapsed=%.0fs\n", count.n.Load(), time.Since(start).Seconds())
			}
		}
	}()
	n, e := io.Copy(count, io.LimitReader(res.Body, size+1))
	elapsed := time.Since(start).Seconds()
	summary := map[string]any{"phase": "download_summary", "bytes": n, "seconds": elapsed, "KiB_per_second": float64(n) / 1024 / elapsed, "target_KiB_per_second": 256, "complete": e == nil && n == size, "tls_verified": true}
	if e != nil {
		summary["error"] = e.Error()
	}
	b, _ := json.Marshal(summary)
	fmt.Println(string(b))
	if e != nil {
		return e
	}
	if n != size {
		return fmt.Errorf("expected %d bytes, received %d", size, n)
	}
	return nil
}
