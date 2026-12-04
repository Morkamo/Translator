package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"net"
	"time"
)

func directICMP(ctx context.Context, dest net.IP, iface string) (string, time.Duration, error) {
	ip, control, err := interfaceBinding(iface)
	if err != nil {
		return "", 0, err
	}
	if ip == nil {
		return "", 0, fmt.Errorf("ICMP test requires an explicit interface")
	}
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(ctx, "ip4:icmp", ip.String())
	if err != nil {
		return ip.String(), 0, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	payload := make([]byte, 24)
	if _, err = rand.Read(payload); err != nil {
		return ip.String(), 0, err
	}
	id := int(payload[0])<<8 | int(payload[1])
	message := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: id, Seq: 1, Data: payload}}
	packet, err := message.Marshal(nil)
	if err != nil {
		return ip.String(), 0, err
	}
	start := time.Now()
	pc.SetDeadline(start.Add(2 * time.Second))
	if _, err = pc.WriteTo(packet, &net.IPAddr{IP: dest}); err != nil {
		return ip.String(), 0, err
	}
	buf := make([]byte, 4096)
	for {
		n, addr, e := pc.ReadFrom(buf)
		if e != nil {
			return ip.String(), 0, e
		}
		if addr.String() != dest.String() {
			continue
		}
		body := buf[:n]
		// Windows raw IPv4 sockets may include the IPv4 header.
		if len(body) >= 20 && body[0]>>4 == 4 {
			h := int(body[0]&15) * 4
			if h < 20 || h > len(body) {
				continue
			}
			body = body[h:]
		}
		m, e := icmp.ParseMessage(1, body)
		if e != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := m.Body.(*icmp.Echo)
		if !ok || echo.ID != id || echo.Seq != 1 || !bytes.Equal(echo.Data, payload) {
			continue
		}
		return ip.String(), time.Since(start), nil
	}
}
