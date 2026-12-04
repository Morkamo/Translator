package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
)

func udpSourcePort(ports []int) (int, error) {
	if len(ports) == 0 {
		return 0, nil
	}
	if len(ports) != 1 || ports[0] < 0 || ports[0] > 65535 {
		return 0, fmt.Errorf("invalid UDP source port")
	}
	return ports[0], nil
}

// Binding random ephemeral candidates avoids repeatedly getting the same
// recently closed port from the OS. The quarantine still decides freshness
// AFTER the exclusive bind. This sends no packets and changes no OS setting.
func measureFreshUDP(ctx context.Context, name string) (net.PacketConn, error) {
	var last error
	for i := 0; i < 32; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		port := 49152 + int(binary.BigEndian.Uint16(b[:])&16383)
		pc, err := measureUDP(ctx, name, port)
		if err == nil {
			return pc, nil
		}
		if !udpPortUnavailable(err) {
			return nil, err
		}
		last = err
	}
	return nil, fmt.Errorf("UDP source ports busy after 32 binds: %w", last)
}
