package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"os"
	"time"
)

type latencySample struct {
	Protocol     string
	Local        string
	Server       string
	Milliseconds float64
	Error        string
}

func runLatency(ctx context.Context, addr, pki, iface, out string) error {
	host, err := validEndpoint(addr, false)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("diagnostic requires a numeric IPv4")
	}
	key, err := loadObfsKey(pki)
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	pc, err := measureUDP(ctx, iface)
	if err != nil {
		return err
	}
	defer pc.Close()
	remote, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	var file *os.File
	if out != "" {
		file, err = os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
	}
	emit := func(s latencySample) {
		b, _ := json.Marshal(s)
		fmt.Println(string(b))
		if file != nil {
			_, _ = file.Write(append(b, '\n'))
		}
	}
	fmt.Println("Comparing direct ICMP and authenticated UDP on interface " + iface + ". No routes are changed.")
	for seq := 1; seq <= 4; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		local, elapsed, e := directICMP(ctx, ip, iface)
		s := latencySample{Protocol: "icmp", Local: local, Server: host, Milliseconds: float64(elapsed) / float64(time.Millisecond)}
		if e != nil {
			s.Error = e.Error()
			s.Milliseconds = 0
		}
		emit(s)
		var token [8]byte
		if _, err = rand.Read(token[:]); err != nil {
			return err
		}
		packet, e := sealHop(aead, id, uint64(seq), 2, token[:], hopClientAD)
		if e != nil {
			return e
		}
		start := time.Now()
		pc.SetDeadline(start.Add(2 * time.Second))
		_, e = pc.WriteTo(packet, remote)
		if e == nil {
			buf := make([]byte, 1500)
			for {
				n, from, re := pc.ReadFrom(buf)
				if re != nil {
					e = re
					break
				}
				if from.String() != remote.String() {
					continue
				}
				got, _, kind, data, de := openHop(aead, buf[:n], hopServerAD)
				if de != nil || got != id || kind != 3 || string(data) != string(token[:]) {
					continue
				}
				break
			}
		}
		s = latencySample{Protocol: "udp-control", Local: pc.LocalAddr().String(), Server: addr, Milliseconds: float64(time.Since(start)) / float64(time.Millisecond)}
		if e != nil {
			s.Error = e.Error()
			s.Milliseconds = 0
		}
		emit(s)
	}
	return nil
}
