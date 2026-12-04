package main

import (
	"context"
	"fmt"
	"net"
	"time"
)

func directICMP(ctx context.Context, dest net.IP, iface string) (string, time.Duration, error) {
	return "", 0, fmt.Errorf("direct ICMP diagnostic implemented for Windows")
}
