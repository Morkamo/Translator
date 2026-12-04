package main

import (
	"context"
	"testing"
)

func TestCaptureRequiresExplicitServer(t *testing.T) {
	for _, args := range [][]string{{"-gateway", "192.0.2.1"}, {"-gateway", "192.0.2.1", "-server", "SERVER_IP"}} {
		if err := runCaptureICMP(context.Background(), args); err == nil {
			t.Fatal("capture must not probe a personal default server")
		}
	}
}
