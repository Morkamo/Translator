package main

import "flag"

type vpnFlags struct {
	flags                                       *flag.FlagSet
	listen, target, pki, server, iface, logFile *string
	portState                                   *string
	steady                                      *bool
	capacity                                    *bool
	throughput                                  *bool
	buffered                                    *bool
	recovery                                    *bool
}

func newVPNFlags(server bool) *vpnFlags {
	name, listen, pki := "listen-vpn", "127.0.0.1:10080", "pki/client"
	if server {
		name, listen, pki = "serve-vpn", ":8444", "pki/server"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	return &vpnFlags{f, f.String("listen", listen, "local listen address"), f.String("target", "127.0.0.1:10001", "loopback server target"), f.String("pki", pki, "credentials"), f.String("server", "", "VPS UDP endpoint"), f.String("interface", "Ethernet", "outgoing interface"), f.String("log", "", "metadata log"), f.String("port-state", "", "persistent source-port quarantine journal (client only)"), f.Bool("steady", false, "small reserve and persistent flow creation budget"), f.Bool("capacity", false, "steady mode with 12000-byte server credit per path"), f.Bool("throughput", false, "experimental 256 KiB/s download target; bounded 40 new paths/s, reserve 16"), f.Bool("buffered", false, "reserve 32 / preparing 12; random source ports; same 40 paths/s budget"), f.Bool("recovery", false, "reserve 24; isolated health streams; verified startup; preserve active downloads")}
}
