package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type wireResult struct {
	Phase    string  `json:"phase"`
	Flows    int64   `json:"flows"`
	Sent     int64   `json:"sent"`
	Received int64   `json:"received"`
	Errors   int64   `json:"errors"`
	MS       int64   `json:"ms"`
	Loss     float64 `json:"loss_percent"`
}

func wireSuite(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("wire-suite", flag.ContinueOnError)
	addr := f.String("server", "", "UDP endpoint")
	pki := f.String("pki", "", "credentials")
	iface := f.String("interface", "Ethernet", "outgoing interface")
	out := f.String("out", "", "report")
	fixedOnly := f.Bool("fixed-only", false, "short test with concurrent receive")
	if e := f.Parse(args); e != nil {
		return e
	}
	if _, e := validEndpoint(*addr, false); e != nil {
		return e
	}
	remote, e := net.ResolveUDPAddr("udp4", *addr)
	if e != nil {
		return e
	}
	key, e := loadObfsKey(*pki)
	if e != nil {
		return e
	}
	a, _ := chacha20poly1305.NewX(key[:])
	file, e := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer file.Close()
	enc := json.NewEncoder(file)
	var usedMu sync.Mutex
	used := map[string]bool{}
	run := func(name string, duration time.Duration, rate, packets int) error {
		start := time.Now()
		var sent, received, errors, flows atomic.Int64
		slots := make(chan struct{}, 128)
		var wg sync.WaitGroup
		job := func() {
			defer wg.Done()
			defer func() { <-slots }()
			var pc net.PacketConn
			for attempt := 0; attempt < 32; attempt++ {
				p, err := measureUDP(ctx, *iface)
				if err != nil {
					errors.Add(1)
					return
				}
				usedMu.Lock()
				fresh := !used[p.LocalAddr().String()]
				if fresh {
					used[p.LocalAddr().String()] = true
				}
				usedMu.Unlock()
				if fresh {
					pc = p
					break
				}
				p.Close()
			}
			if pc == nil {
				errors.Add(1)
				return
			}
			defer pc.Close()
			flows.Add(1)
			if b, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
				readSize := 128 << 10
				if packets > 4 {
					readSize = 1 << 20
				}
				b.SetReadBuffer(readSize)
			}
			var id [16]byte
			rand.Read(id[:])
			payload := make([]byte, 1200)
			rand.Read(payload)
			seen := make(map[uint64]bool)
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				pc.SetReadDeadline(time.Now().Add(time.Duration(packets)*25*time.Millisecond + 1200*time.Millisecond))
				buf := make([]byte, 2048)
				for len(seen) < packets {
					n, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					if from.String() != remote.String() {
						continue
					}
					got, seq, kind, data, err := openHop(a, buf[:n], hopServerAD)
					if err != nil || got != id || kind != 9 || seq < 1 || seq > uint64(packets) || seen[seq] || len(data) != len(payload) {
						continue
					}
					match := true
					for i := range data {
						if data[i] != payload[i] {
							match = false
							break
						}
					}
					if match {
						seen[seq] = true
						received.Add(1)
					}
				}
			}()
			for seq := 1; seq <= packets; seq++ {
				packet, err := sealHop(a, id, uint64(seq), 8, payload, hopClientAD)
				if err != nil {
					errors.Add(1)
					return
				}
				if n, err := pc.WriteTo(packet, remote); err != nil || n != len(packet) {
					errors.Add(1)
				} else {
					sent.Add(1)
				}
				if seq < packets {
					select {
					case <-ctx.Done():
						return
					case <-time.After(25 * time.Millisecond):
					}
				}
			}

			<-readDone
		}
		interval := time.Second / time.Duration(rate)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for time.Since(start) < duration {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
			select {
			case slots <- struct{}{}:
				wg.Add(1)
				go job()
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		wg.Wait()
		r := wireResult{Phase: name, Flows: flows.Load(), Sent: sent.Load(), Received: received.Load(), Errors: errors.Load(), MS: time.Since(start).Milliseconds()}
		if r.Sent > 0 {
			r.Loss = 100 * float64(r.Sent-r.Received) / float64(r.Sent)
		}
		if e := enc.Encode(r); e != nil {
			return e
		}
		fmt.Printf("%s: flows=%d received=%d/%d loss=%.1f%% errors=%d\n", name, r.Flows, r.Received, r.Sent, r.Loss, r.Errors)
		return nil
	}
	if *fixedOnly {
		fmt.Println("Concurrent receive, one UDP tuple, 64 packets, about 4 seconds.")
		return run("fixed_tuple_concurrent", time.Millisecond, 1, 64)
	}
	quiet := func(seconds int) error {
		fmt.Printf("Quiet period: %ds. Keep other Translator windows closed.\n", seconds)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(seconds) * time.Second):
			return nil
		}
	}
	fmt.Println("RAW ENCRYPTED UDP: bypasses QUIC, Xray and VLESS. About 2 minutes, up to 20 MiB traffic. INCY must remain on its old working profile.")
	if e = quiet(20); e != nil {
		return e
	}
	if e = run("low_rate", 15*time.Second, 5, 4); e != nil {
		return e
	}
	if e = run("high_rate", 20*time.Second, 80, 4); e != nil {
		return e
	}
	if e = quiet(30); e != nil {
		return e
	}
	if e = run("after_quiet", 15*time.Second, 5, 4); e != nil {
		return e
	}
	// One deliberately long flow, after the recovery comparison, checks a per-tuple cap.
	if e = run("fixed_tuple", time.Millisecond, 1, 64); e != nil {
		return e
	}
	return nil
}
