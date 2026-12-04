package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"regexp"
	"sort"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const suiteTimeout = 150 * time.Second

var suiteFingerprint = regexp.MustCompile(`(?mi)^Server ED25519 fingerprint[ \t]*:[ \t]*(?:[0-9]+[ \t]+)?(SHA256:[A-Za-z0-9+/]+)(?:[ \t][^\r\n]*)?[\r]*$`)

type echoSample struct {
	SentUTC         time.Time `json:"sent_utc"`
	ReceivedUTC     time.Time `json:"received_utc"`
	Milliseconds    float64   `json:"ms"`
	BulkBytesAtSend int64     `json:"bulk_bytes_at_send"`
}

type echoMark struct {
	sent      time.Time
	bulkBytes int64
}

func echoSeries(ctx context.Context, input io.Writer, output io.Reader, count int, interval time.Duration, bulk *atomic.Int64) ([]echoSample, error) {
	marks := make(chan echoMark, count)
	result := make(chan error, 1)
	go func() {
		defer close(marks)
		for i := 0; i < count; i++ {
			if i > 0 {
				select {
				case <-ctx.Done():
					result <- ctx.Err()
					return
				case <-time.After(interval):
				}
			}
			mark := echoMark{sent: time.Now(), bulkBytes: bulk.Load()}
			if _, err := input.Write([]byte{byte('a' + i%26)}); err != nil {
				result <- err
				return
			}
			marks <- mark
		}
		result <- nil
	}()
	samples := make([]echoSample, 0, count)
	var b [1]byte
	for i := 0; i < count; i++ {
		mark, ok := <-marks
		if !ok {
			return samples, <-result
		}
		if _, err := io.ReadFull(output, b[:]); err != nil {
			return samples, err
		}
		received := time.Now()
		if b[0] != byte('a'+i%26) {
			return samples, fmt.Errorf("unexpected echo at sample %d", i+1)
		}
		samples = append(samples, echoSample{mark.sent.UTC(), received.UTC(), float64(received.Sub(mark.sent)) / float64(time.Millisecond), mark.bulkBytes})
	}
	return samples, <-result
}

type bulkCounter struct {
	bytes   atomic.Int64
	started chan struct{}
}

func (c *bulkCounter) Write(p []byte) (int, error) {
	if c.bytes.Add(int64(len(p))) == int64(len(p)) {
		close(c.started)
	}
	return len(p), nil
}

func runSSHSuite(ctx context.Context, local, keyPath, infoPath, out string) (runErr error) {
	if _, err := validEndpoint(local, true); err != nil {
		return err
	}
	report, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer report.Close()
	encoder := json.NewEncoder(report)
	defer func() {
		if runErr != nil {
			_ = encoder.Encode(map[string]any{"phase": "error", "message": runErr.Error(), "utc": time.Now().UTC()})
		}
	}()
	info, err := os.ReadFile(infoPath)
	if err != nil {
		return err
	}
	fp := suiteFingerprint.FindSubmatch(info)
	if len(fp) != 2 {
		return fmt.Errorf("missing Server ED25519 fingerprint in server info")
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, suiteTimeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", local)
	if err != nil {
		return err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if err = raw.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return err
	}
	cfg := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if ssh.FingerprintSHA256(k) != string(fp[1]) {
			return fmt.Errorf("SSH host fingerprint mismatch")
		}
		return nil
	}}
	start := time.Now()
	conn, ch, requests, err := ssh.NewClientConn(raw, local, cfg)
	if err != nil {
		return err
	}
	client := ssh.NewClient(conn, ch, requests)
	defer client.Close()
	end, _ := ctx.Deadline()
	if err = raw.SetDeadline(end); err != nil {
		return err
	}
	if err = encoder.Encode(map[string]any{"phase": "ssh_connect", "utc": start.UTC(), "ms": time.Since(start).Milliseconds()}); err != nil {
		return err
	}

	terminal, err := client.NewSession()
	if err != nil {
		return err
	}
	defer terminal.Close()
	if err = terminal.RequestPty("xterm", 40, 120, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return err
	}
	input, err := terminal.StdinPipe()
	if err != nil {
		return err
	}
	output, err := terminal.StdoutPipe()
	if err != nil {
		return err
	}
	if err = terminal.Start("stty raw -echo && printf R && exec cat"); err != nil {
		return err
	}
	var ready [1]byte
	if _, err = io.ReadFull(output, ready[:]); err != nil {
		return err
	}
	if ready[0] != 'R' {
		return fmt.Errorf("unexpected PTY readiness response")
	}

	bulk := &bulkCounter{started: make(chan struct{})}
	phase := func(name string, count int, interval time.Duration) error {
		fmt.Println("Running", name)
		samples, phaseErr := echoSeries(ctx, input, output, count, interval, &bulk.bytes)
		ordered := make([]float64, len(samples))
		for i, sample := range samples {
			ordered[i] = sample.Milliseconds
		}
		sort.Float64s(ordered)
		entry := map[string]any{"phase": name, "expected": count, "received": len(samples), "samples": samples}
		if len(ordered) > 0 {
			pct := func(p float64) float64 { return ordered[int(math.Ceil(p*float64(len(ordered))))-1] }
			entry["p50_ms"], entry["p95_ms"], entry["max_ms"] = pct(.5), pct(.95), ordered[len(ordered)-1]
			fmt.Printf("  %d/%d  p50 %.0f ms  p95 %.0f ms  max %.0f ms\n", len(samples), count, pct(.5), pct(.95), ordered[len(ordered)-1])
		}
		if err := encoder.Encode(entry); err != nil {
			return err
		}
		return phaseErr
	}
	if err = phase("normal_typing", 16, 300*time.Millisecond); err != nil {
		return err
	}
	if err = phase("typing_burst", 80, 25*time.Millisecond); err != nil {
		return err
	}
	fmt.Println("Waiting 15 seconds before the idle test")
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(15 * time.Second):
	}
	if err = phase("after_idle", 12, 200*time.Millisecond); err != nil {
		return err
	}

	download, err := client.NewSession()
	if err != nil {
		return err
	}
	defer download.Close()
	download.Stdout = bulk
	const downloadBytes = 4 * 1024 * 1024
	bulkStart := time.Now()
	if err = download.Start("head -c 4194304 /dev/zero"); err != nil {
		return err
	}
	type downloadResult struct {
		err      error
		duration time.Duration
	}
	bulkDone := make(chan downloadResult, 1)
	go func() { err := download.Wait(); bulkDone <- downloadResult{err, time.Since(bulkStart)} }()
	select {
	case <-bulk.started:
	case result := <-bulkDone:
		return fmt.Errorf("download ended before the typing phase: %v", result.err)
	case <-ctx.Done():
		return ctx.Err()
	}
	before := bulk.bytes.Load()
	if err = phase("typing_during_download", 80, 25*time.Millisecond); err != nil {
		return err
	}
	after := bulk.bytes.Load()
	result := <-bulkDone
	if result.err != nil {
		return result.err
	}
	duration := result.duration
	if err = encoder.Encode(map[string]any{"phase": "download", "start_utc": bulkStart.UTC(), "bytes": bulk.bytes.Load(), "bytes_during_typing": after - before, "ms": duration.Milliseconds(), "mbit_per_second": float64(bulk.bytes.Load()) * 8 / 1e6 / duration.Seconds()}); err != nil {
		return err
	}
	if bulk.bytes.Load() != downloadBytes {
		return fmt.Errorf("incomplete download: %d of %d bytes", bulk.bytes.Load(), downloadBytes)
	}
	fmt.Printf("Download %d bytes in %s. During typing: %d bytes.\n", downloadBytes, duration.Round(time.Millisecond), after-before)
	return nil
}
