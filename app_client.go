package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type appEvent struct {
	text   string
	detail bool
}
type clientPanel struct {
	mu      sync.Mutex
	events  []appEvent
	basic   []string
	file    io.Writer
	details bool
	page    int
}

func cleanAppText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 192 {
		s = s[:192]
	}
	return strings.TrimSpace(s)
}
func (p *clientPanel) Write(b []byte) (int, error) {
	raw := cleanAppText(string(b))
	if raw == "" {
		return len(b), nil
	}
	msg := raw
	detail := true
	switch {
	case strings.Contains(raw, "shared session established"):
		msg = "Connected"
		detail = false
	case strings.Contains(raw, "startup failed"), strings.Contains(raw, "reconnect pending"):
		msg = "Connection retry"
		detail = false
	case strings.Contains(raw, "runtime reset"):
		msg = "Reconnecting"
		detail = false
	case strings.Contains(raw, "health FAILED"):
		msg = "Health check failed"
		detail = false
	case strings.Contains(raw, "session preserved"):
		msg = "Connection retained"
		detail = false
	case strings.Contains(raw, "LOCAL LISTENER"):
		msg = "Local listener ready"
		detail = false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	stamp := time.Now().Format("15:04:05")
	if p.file != nil {
		if _, e := fmt.Fprintf(p.file, "%s %s\n", stamp, raw); e != nil {
			msg = "Log file unavailable"
			detail = false
		}
	}
	if len(p.events) == 128 {
		copy(p.events, p.events[1:])
		p.events = p.events[:127]
	}
	p.events = append(p.events, appEvent{stamp + " " + msg, detail})
	if !detail {
		if len(p.basic) == 64 {
			copy(p.basic, p.basic[1:])
			p.basic = p.basic[:63]
		}
		p.basic = append(p.basic, stamp+" "+msg)
	}
	return len(b), nil
}

type appPort struct {
	port, state string
	age         int
	up, down    int
}
type appStats struct {
	state                                string
	generation                           int64
	active                               int64
	down, up                             uint64
	ready, pending, draining, quarantine int
	fresh, rejected, exhausted           uint64
	rtt                                  float64
	wireUp, wireDown                     uint64
	ports                                []appPort
}

func snapshotClient(p *vpnPool, previous appStats) appStats {
	if p == nil {
		return previous
	}
	s := previous
	s.down = p.downloaded.Load()
	s.up = p.uploaded.Load()
	s.active = p.active.Load()
	s.generation = p.dials.Load()
	if !p.mu.TryLock() {
		s.state = "Connecting"
		return s
	}
	conn, pc := p.conn, p.pc
	p.mu.Unlock()
	s.state = "Connecting"
	if pc == nil {
		s.ready = 0
		s.pending = 0
		s.draining = 0
		s.ports = nil
	}
	if conn != nil && conn.Context().Err() == nil {
		s.state = "Connected"
	}
	if pc != nil && pc.mu.TryLock() {
		s.ready = 0
		s.pending = 0
		s.draining = 0
		s.ports = nil
		for _, v := range pc.sockets {
			state := "preparing"
			if !v.retired.IsZero() {
				s.draining++
				state = "draining"
			} else if v.poolReady {
				s.ready++
				state = "ready"
				if v.downBytes > 0 {
					state = "active"
				}
			} else {
				s.pending++
			}
			_, port, _ := net.SplitHostPort(v.pc.LocalAddr().String())
			s.ports = append(s.ports, appPort{port, state, int(time.Since(v.created).Seconds()), v.spent, v.downBytes})
		}
		s.rtt = pc.stats.RTTMillis
		s.wireUp = pc.stats.WireSent
		s.wireDown = pc.stats.WireReceived
		pc.mu.Unlock()
	}
	if q := p.ports; q != nil && q.mu.TryLock() {
		s.quarantine = len(q.used)
		s.fresh = q.accepted
		s.rejected = q.rejected
		s.exhausted = q.exhausted
		q.mu.Unlock()
	}
	return s
}
func (p *clientPanel) frame(cfg clientConfig, s appStats, down, up float64, age time.Duration, width, height int) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	rows := []string{fmt.Sprintf("Translator %s   %s   Session %d", buildVersion, s.state, s.generation), fmt.Sprintf("Server %s   Local %s   Link %s", cfg.Server, cfg.Listen, cfg.Interface), fmt.Sprintf("Down %7.1f KiB/s   Up %7.1f KiB/s   Streams %d   Age %s", down, up, s.active, age.Round(time.Second))}
	if p.details {
		rows = append(rows, fmt.Sprintf("Ready %d   Preparing %d   Draining %d   RTT %.0f ms", s.ready, s.pending, s.draining, s.rtt), fmt.Sprintf("Quarantine %d   Fresh %d   Rejected %d   Exhausted %d", s.quarantine, s.fresh, s.rejected, s.exhausted), fmt.Sprintf("Wire RX %d   TX %d bytes", s.wireDown, s.wireUp), "PORT    STATE        AGE   SPENT DATA-RX")
		count := max(1, min(8, height-15))
		pages := max(1, (len(s.ports)+count-1)/count)
		p.page = p.page % pages
		start := p.page * count
		for i := start; i < min(start+count, len(s.ports)); i++ {
			v := s.ports[i]
			rows = append(rows, fmt.Sprintf("%-7s %-11s %4ds %7d %7d", v.port, v.state, v.age, v.up, v.down))
		}
		rows = append(rows, fmt.Sprintf("Ports page %d/%d", p.page+1, pages))
	}
	rows = append(rows, "")
	visible := append([]string(nil), p.basic...)
	if p.details {
		visible = nil
		for _, e := range p.events {
			visible = append(visible, e.text)
		}
	}
	available := max(0, height-len(rows)-2)
	if len(visible) > available {
		visible = visible[len(visible)-available:]
	}
	rows = append(rows, visible...)
	for len(rows) < height-2 {
		rows = append(rows, "")
	}
	rows = append(rows, "[D] Details   [N/P] Ports   [Q] Quit   Ctrl+C Stop")
	if len(rows) > height-1 {
		rows = rows[:height-1]
	}
	var b strings.Builder
	b.WriteString("\x1b[H")
	for _, r := range rows {
		r = cleanAppText(r)
		if len(r) > width-1 {
			r = r[:width-1]
		}
		b.WriteString("\x1b[2K" + r + "\n")
	}
	b.WriteString("\x1b[J")
	return b.String()
}
func runClientApp(parent context.Context, args []string) error {
	f := flag.NewFlagSet("client", flag.ContinueOnError)
	path := f.String("config", defaultAppConfig(), "client configuration")
	check := f.Bool("check", false, "validate configuration only")
	if e := f.Parse(args); e != nil {
		return e
	}
	if !*check {
		ready, e := ensureClientAdmin()
		if e != nil {
			return e
		}
		if !ready {
			return nil
		}
		restore, e := openClientConsole()
		if e != nil {
			return e
		}
		defer restore()
		if e = secureAppDirectory(filepath.Dir(*path)); e != nil {
			return e
		}
	}
	var cfg clientConfig
	e := readJSON(*path, &cfg)
	if e != nil && !*check && os.IsNotExist(e) {
		fmt.Println("Translator\nImport a private client bundle. Credentials stay on this computer.")
		fmt.Print("Bundle path: ")
		bundle, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		bundle = strings.Trim(strings.TrimSpace(bundle), "\"")
		if e = importClientBundle(bundle, *path); e != nil {
			return e
		}
		e = readJSON(*path, &cfg)
	}
	if e != nil {
		return e
	}
	if e = cfg.validate(); e != nil {
		return e
	}
	base := filepath.Dir(*path)
	pki := relativeTo(base, cfg.Credentials)
	host, _, _ := net.SplitHostPort(cfg.Server)
	if e = validateClientCredentials(pki, host); e != nil {
		return e
	}
	if *check {
		fmt.Println("Configuration valid")
		return nil
	}
	data := relativeTo(base, cfg.DataDir)
	if e = secureAppDirectory(data); e != nil {
		return e
	}
	ports, e := openVPNPortQuarantine(filepath.Join(data, "ports.jsonl"), 330*time.Second)
	if e != nil {
		return e
	}
	defer ports.Close()
	ports.enableThroughput()
	cleanup, e := prepareClientFirewall(cfg)
	if e != nil {
		return e
	}
	defer cleanup()
	logs, e := openBoundedLog(filepath.Join(data, "client.log"), cfg.LogBytes)
	if e != nil {
		return e
	}
	defer logs.Close()
	panel := &clientPanel{file: logs}
	oldLog, oldFlags, oldHop := log.Writer(), log.Flags(), hopEventLogger
	log.SetFlags(0)
	log.SetOutput(panel)
	hopEventLogger = func(s string, a ...any) { fmt.Fprintf(panel, s, a...) }
	defer func() { log.SetOutput(oldLog); log.SetFlags(oldFlags); hopEventLogger = oldHop }()
	ln, e := net.Listen("tcp4", cfg.Listen)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var pool atomic.Pointer[vpnPool]
	done := make(chan error, 1)
	go func() {
		done <- runVPNListener(ctx, ln, cfg.Server, pki, cfg.Interface, func(p *vpnPool) {
			p.ports = ports
			p.steady = true
			p.capacity = true
			p.throughput = true
			p.recovery = true
			pool.Store(p)
		})
	}()
	keys, restoreInput := clientConsoleKeys()
	defer restoreInput()
	fmt.Print("\x1b[2J\x1b[H\x1b[?25l")
	defer fmt.Print("\x1b[?25h\n")
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	s := appStats{state: "Connecting"}
	last := time.Now()
	var prevDown, prevUp uint64
	sessionAt := last
	var generation int64
	for {
		select {
		case e := <-done:
			return e
		case <-ctx.Done():
			cancel()
			return <-done
		case key := <-keys:
			panel.mu.Lock()
			switch key {
			case 'd', 'D':
				panel.details = !panel.details
			case 'n', 'N':
				panel.page++
			case 'p', 'P':
				panel.page = max(0, panel.page-1)
			}
			panel.mu.Unlock()
			if key == 'q' || key == 'Q' {
				cancel()
				return <-done
			}
		case now := <-tick.C:
			s = snapshotClient(pool.Load(), s)
			elapsed := now.Sub(last).Seconds()
			down, up := float64(s.down-prevDown)/1024/elapsed, float64(s.up-prevUp)/1024/elapsed
			if generation != s.generation {
				generation = s.generation
				sessionAt = now
			}
			w, h := clientConsoleSize()
			fmt.Print(panel.frame(cfg, s, down, up, now.Sub(sessionAt), w, h))
			last = now
			prevDown = s.down
			prevUp = s.up
		}
	}
}
