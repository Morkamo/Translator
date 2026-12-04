package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// Three small direct probes, no UDP flows, DNS, route changes or VPN traffic.
func runCaptureICMP(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("capture-icmp", flag.ContinueOnError)
	iface := f.String("interface", "Ethernet", "explicit outgoing interface")
	gateway := f.String("gateway", "", "numeric IPv4 gateway")
	server := f.String("server", "", "numeric server IPv4")
	if err := f.Parse(args); err != nil {
		return err
	}
	if net.ParseIP(*gateway).To4() == nil {
		return fmt.Errorf("IPv4 gateway required")
	}
	if net.ParseIP(*server).To4() == nil {
		return fmt.Errorf("server IPv4 required")
	}
	type result struct {
		Target, Local, Error string
		MS                   float64
	}
	targets := []string{*gateway, *server, "1.1.1.1"}
	results := make([]result, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local, d, err := directICMP(ctx, net.ParseIP(target), *iface)
			r := result{Target: target, Local: local, MS: float64(d) / float64(time.Millisecond)}
			if err != nil {
				r.Error = err.Error()
				r.MS = -1
			}
			results[i] = r
		}()
	}
	wg.Wait()
	return json.NewEncoder(os.Stdout).Encode(results)
}
