package main

import (
	"bufio"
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
	"sync"
	"time"
)

type responseConn struct {
	net.Conn
	first bool
}

func (c *responseConn) Read(p []byte) (int, error) {
	if !c.first {
		var h [2]byte
		if _, e := io.ReadFull(c.Conn, h[:]); e != nil {
			return 0, e
		}
		if h[0] != 0 {
			return 0, fmt.Errorf("unsupported VLESS response")
		}
		if _, e := io.CopyN(io.Discard, c.Conn, int64(h[1])); e != nil {
			return 0, e
		}
		c.first = true
	}
	return c.Conn.Read(p)
}
func check(profile, endpoint string, quiet bool) error {
	host, _, e := net.SplitHostPort(endpoint)
	if e != nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("probe endpoint must be loopback")
	}
	b, e := os.ReadFile(profile)
	if e != nil {
		return e
	}
	u, e := url.Parse(strings.TrimSpace(string(b)))
	if e != nil || u.Scheme != "vless" || u.User == nil {
		return fmt.Errorf("invalid VLESS profile")
	}
	if u.Query().Get("security") != "none" || u.Query().Get("type") != "tcp" || u.Query().Get("encryption") != "none" || u.Query().Get("flow") != "" {
		return fmt.Errorf("probe supports only plain VLESS TCP without flow")
	}
	uuid, e := hex.DecodeString(strings.ReplaceAll(u.User.Username(), "-", ""))
	if e != nil || len(uuid) != 16 {
		return fmt.Errorf("invalid UUID")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	start := time.Now()
	raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	if e != nil {
		return e
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(30 * time.Second))
	domain := "example.com"
	header := append([]byte{0}, uuid...)
	header = append(header, 0, 1, 1, 187, 2, byte(len(domain)))
	header = append(header, domain...)
	if _, e = raw.Write(header); e != nil {
		return e
	}
	secure := tls.Client(&responseConn{Conn: raw}, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
	if e = secure.HandshakeContext(ctx); e != nil {
		return fmt.Errorf("HTTPS handshake through VLESS: %w", e)
	}
	req, _ := http.NewRequest("GET", "https://"+domain+"/", nil)
	req.Close = true
	req.Header.Set("User-Agent", "Translator-VPN-Probe")
	if e = req.Write(secure); e != nil {
		return e
	}
	res, e := http.ReadResponse(bufio.NewReader(secure), req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	n, e := io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	if e != nil {
		return e
	}
	if res.StatusCode != 200 || n == 0 {
		return fmt.Errorf("unexpected HTTP status or empty body: %d", res.StatusCode)
	}
	if quiet {
		return nil
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "endpoint": endpoint, "https": "example.com", "tls_verified": true, "status": res.StatusCode, "bytes": n, "ms": time.Since(start).Milliseconds()})
}
func main() {
	p := flag.String("profile", "VPN-Profile-INCY.txt", "VLESS profile file")
	l := flag.String("local", "127.0.0.1:10080", "Translator listener")
	n := flag.Int("parallel", 1, "concurrent requests (1-32)")
	rounds := flag.Int("rounds", 1, "rounds (1-10)")
	pause := flag.Duration("pause", 10*time.Second, "pause between rounds")
	quiet := flag.Bool("quiet", false, "print summaries only")
	flag.Parse()
	if *n < 1 || *n > 32 || *rounds < 1 || *rounds > 10 || *pause < 0 || *pause > time.Minute {
		fmt.Fprintln(os.Stderr, "invalid probe limits")
		os.Exit(1)
	}
	passed, total := 0, 0
	for round := 1; round <= *rounds; round++ {
		if round > 1 {
			time.Sleep(*pause)
		}
		start := time.Now()
		var wg sync.WaitGroup
		errs := make(chan error, *n)
		for i := 0; i < *n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); errs <- check(*p, *l, *quiet) }()
		}
		wg.Wait()
		close(errs)
		failed := 0
		for e := range errs {
			if e != nil {
				failed++
				fmt.Fprintln(os.Stderr, "VPN probe:", e)
			}
		}
		passed += *n - failed
		total += *n
		json.NewEncoder(os.Stdout).Encode(map[string]any{"phase": "round_summary", "round": round, "expected": *n, "passed": *n - failed, "failed": failed, "ms": time.Since(start).Milliseconds()})
		if failed > 0 {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"phase": "parallel_summary", "expected": total, "passed": passed, "failed": total - passed})
			os.Exit(1)
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"phase": "parallel_summary", "expected": total, "passed": passed, "failed": 0, "rounds": *rounds, "tls_verified": true})
}
