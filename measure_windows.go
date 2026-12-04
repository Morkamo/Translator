package main

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"strconv"
	"syscall"
)

func udpPortUnavailable(err error) bool {
	// Winsock errors differ from syscall's POSIX-compatible error constants.
	return errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013)) || errors.Is(err, syscall.EADDRINUSE)
}

func interfaceBinding(name string) (net.IP, func(string, string, syscall.RawConn) error, error) {
	if name == "" {
		return nil, nil, nil
	}
	nic, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, err
	}
	addresses, err := nic.Addrs()
	if err != nil {
		return nil, nil, err
	}
	var ip net.IP
	for _, a := range addresses {
		candidate, _, e := net.ParseCIDR(a.String())
		if e == nil && candidate.To4() != nil {
			ip = candidate.To4()
			break
		}
	}
	if ip == nil {
		return nil, nil, fmt.Errorf("interface has no IPv4")
	}
	control := func(network, address string, raw syscall.RawConn) error {
		var socketErr error
		err := raw.Control(func(fd uintptr) {
			socketErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, int(bits.ReverseBytes32(uint32(nic.Index))))
		})
		if err != nil {
			return err
		}
		return socketErr
	}
	return ip, control, nil
}
func measureDialer(name string) (*net.Dialer, error) {
	ip, control, err := interfaceBinding(name)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Control: control}
	if ip != nil {
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return d, nil
}
func measureUDP(ctx context.Context, name string, sourcePort ...int) (net.PacketConn, error) {
	port, err := udpSourcePort(sourcePort)
	if err != nil {
		return nil, err
	}
	ip, control, err := interfaceBinding(name)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	if ip != nil {
		address = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	}
	lc := net.ListenConfig{Control: control}
	return lc.ListenPacket(ctx, "udp4", address)
}
