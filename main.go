package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		if reportClientError(err, os.Args[1:]) {
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "translator:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		args = []string{"client"}
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "client":
		return runClientApp(ctx, args[1:])
	case "server", "provision", "export-client", "import", "guard", "version":
		return runPackageCommand(ctx, args)
	case "capture-icmp":
		return runCaptureICMP(ctx, args[1:])
	case "wire-suite":
		return wireSuite(ctx, args[1:])
	case "serve-vpn", "listen-vpn":
		return runVPNCommand(ctx, args[0] == "serve-vpn", args[1:])
	case "ssh-suite":
		local := flags.String("local", "127.0.0.1:2223", "Translator loopback listener")
		key := flags.String("key", "", "SSH private key file")
		info := flags.String("info", "", "server info file with SSH fingerprint")
		out := flags.String("out", "", "JSONL report path")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return runSSHSuite(ctx, *local, *key, *info, *out)
	case "latency":
		server := flags.String("server", "", "numeric VPS IPv4:UDP-port")
		pki := flags.String("pki", "pki/client", "client credentials")
		iface := flags.String("interface", "Ethernet", "outgoing interface")
		out := flags.String("out", "", "append diagnostic JSON results")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return runLatency(ctx, *server, *pki, *iface, *out)
	case "serve-hop":
		listen := flags.String("listen", ":8443", "UDP listen address")
		target := flags.String("target", "127.0.0.1:22", "loopback TCP target")
		pki := flags.String("pki", "pki/server", "server credentials")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return serveHop(ctx, *listen, *target, *pki)
	case "listen-hop":
		listen := flags.String("listen", "127.0.0.1:2222", "local loopback TCP listener")
		server := flags.String("server", "", "VPS IP:UDP-port")
		pki := flags.String("pki", "pki/client", "client credentials")
		iface := flags.String("interface", "Ethernet", "outgoing interface")
		logFile := flags.String("log", "", "append session metadata to this file")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		if *logFile != "" {
			file, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			defer file.Close()
			log.SetOutput(io.MultiWriter(os.Stderr, file))
			flags := log.LstdFlags
			if os.Getenv("QLOGDIR") != "" {
				flags |= log.Lmicroseconds | log.LUTC
			}
			hopEventLogger = log.New(file, "", flags).Printf
		}
		return listenHop(ctx, *listen, *server, *pki, *iface)
	case "measure-udp-serve":
		pki := flags.String("pki", "pki/server", "server credential directory")
		listen := flags.String("listen", ":8443", "UDP listen address")
		obfs := flags.Bool("obfs", false, "Salamander packet obfuscation using pki/obfs.key")
		hop := flags.Bool("hop", false, "authenticated source-port hopping envelope")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		if *obfs && *hop {
			return fmt.Errorf("choose obfs or hop")
		}
		return runUDPMeasureServer(ctx, *pki, *listen, *obfs, *hop)
	case "measure-serve":
		pki := flags.String("pki", "pki/server", "server credential directory")
		host := flags.String("host", "", "local listen IP")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return runMeasureServer(ctx, *pki, *host)
	case "measure":
		server := flags.String("server", "", "server IP:port")
		pki := flags.String("pki", "pki/client", "client credential directory")
		transport := flags.String("transport", "https", "https, tls, quic, quic-obfs, quic-hop, or quic-hop-fixed")
		iface := flags.String("interface", "", "bind to named network interface")
		out := flags.String("out", "", "append JSON results to file")
		direction := flags.String("direction", "down", "up or down")
		size := flags.Int("bytes", 65536, "payload bytes (1 to 1048576)")
		chunk := flags.Int("chunk", 4096, "application write size")
		pause := flags.Int("pause", 0, "pause before payload, seconds")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return runMeasurement(ctx, *server, *pki, *transport, *iface, *out, measureRequest{ID: fmt.Sprint(time.Now().UnixNano()), Direction: *direction, Bytes: *size, Chunk: *chunk, PauseSeconds: *pause})
	case "init":
		host := flags.String("host", "", "VPS IP or DNS name for the server certificate")
		output := flags.String("out", "pki", "new directory for server and client credentials")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		if err := createPKI(*output, *host); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Created %s. Transfer only its server subdirectory to the VPS.\n", *output)
		return nil
	case "serve":
		listen := flags.String("listen", ":8443", "UDP listen address")
		target := flags.String("target", "127.0.0.1:22", "local TCP address of sshd")
		pki := flags.String("pki", "pki/server", "server credential directory")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		return serve(ctx, *listen, *target, *pki)
	case "connect", "probe":
		server := flags.String("server", "", "VPS address as host:UDP-port")
		pki := flags.String("pki", "pki/client", "client credential directory")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		if args[0] == "probe" {
			return probe(ctx, *server, *pki)
		}
		return connect(ctx, *server, *pki)
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stderr, "Usage: translator <init|serve|connect|probe> [options]")
		fmt.Fprintln(os.Stderr, "Run translator <command> -h for command options.")
		return nil
	default:
		return fmt.Errorf("unknown command %q (try translator -h)", args[0])
	}
}

func parse(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument %q", flags.Arg(0))
	}
	return nil
}
