package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
)

func udpPortUnavailable(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES)
}

func measureDialer(name string) (*net.Dialer, error) {
	if name != "" {
		return nil, fmt.Errorf("interface binding supported on Windows only")
	}
	return &net.Dialer{}, nil
}
func measureUDP(ctx context.Context, name string, sourcePort ...int) (net.PacketConn, error) {
	port, err := udpSourcePort(sourcePort)
	if err != nil {
		return nil, err
	}
	if name != "" {
		return nil, fmt.Errorf("interface binding supported on Windows only")
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
}
