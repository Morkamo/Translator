package main

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var buildVersion = "0.3.0"

type clientConfig struct {
	Version     int      `json:"version"`
	Server      string   `json:"server"`
	Listen      string   `json:"listen"`
	Interface   string   `json:"interface"`
	Credentials string   `json:"credentials"`
	DataDir     string   `json:"data_dir"`
	LogBytes    int64    `json:"log_bytes"`
	AllowedApps []string `json:"allowed_apps,omitempty"`
}
type serverConfig struct {
	Listen      string `json:"listen"`
	Target      string `json:"target"`
	Credentials string `json:"credentials"`
	Log         string `json:"log"`
}

func defaultClientConfig(server string) clientConfig {
	return clientConfig{1, server, "127.0.0.1:10080", "Ethernet", "credentials", "data", 2 << 20, nil}
}
func readJSON(path string, out any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 65537))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return fmt.Errorf("invalid configuration: %w", e)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("configuration has trailing data")
	}
	return nil
}
func writeJSON(path string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	tmp := path + ".tmp"
	if e = os.WriteFile(tmp, append(b, '\n'), 0600); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func relativeTo(base, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(base, path)
}
func (c *clientConfig) validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported configuration version")
	}
	host, port, e := net.SplitHostPort(c.Server)
	if e != nil || !validHost(host) {
		return fmt.Errorf("server must be host:port")
	}
	p, e := strconv.Atoi(port)
	if e != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid server port")
	}
	if _, e = validEndpoint(c.Listen, true); e != nil {
		return e
	}
	if c.Credentials == "" || c.DataDir == "" || c.Interface == "" {
		return fmt.Errorf("credentials, data_dir and interface are required")
	}
	for _, path := range []string{c.Credentials, c.DataDir} {
		clean := filepath.Clean(path)
		if filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("credentials and data_dir must stay inside the configuration directory")
		}
	}
	if c.LogBytes < 65536 || c.LogBytes > 8<<20 {
		return fmt.Errorf("log_bytes must be between 65536 and 8388608")
	}
	return nil
}
func runPackageCommand(ctx context.Context, args []string) error {
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "version":
		fmt.Println("Translator", buildVersion)
		return nil
	case "guard":
		return runAppGuard(args[1:])
	case "import":
		bundle := f.String("bundle", "", "client bundle zip")
		cfg := f.String("config", defaultAppConfig(), "client configuration")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *bundle == "" {
			return fmt.Errorf("bundle is required")
		}
		return importClientBundle(*bundle, *cfg)
	case "export-client":
		pki := f.String("pki", "", "client credentials directory")
		server := f.String("server", "", "server host:port")
		out := f.String("out", "client-bundle.zip", "private output bundle")
		profile := f.String("vless-profile", "", "optional local VLESS profile")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		return exportClientBundle(*pki, *server, *out, *profile)
	case "provision":
		host := f.String("host", "", "public server IPv4 or hostname")
		port := f.Int("port", 8444, "UDP port")
		dir := f.String("dir", "/etc/translator", "new state directory")
		target := f.String("target", "127.0.0.1:10001", "loopback TCP target")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if !validHost(*host) || *port < 1 || *port > 65535 {
			return fmt.Errorf("invalid host or port")
		}
		if _, e := validEndpoint(*target, true); e != nil {
			return e
		}
		if _, e := os.Stat(filepath.Join(*dir, "server.json")); e == nil {
			return fmt.Errorf("server configuration already exists")
		}
		if e := os.MkdirAll(*dir, 0700); e != nil {
			return e
		}
		if e := createPKI(filepath.Join(*dir, "pki"), *host); e != nil {
			return e
		}
		key := make([]byte, 32)
		if _, e := rand.Read(key); e != nil {
			return e
		}
		for _, role := range []string{"server", "client"} {
			if e := os.WriteFile(filepath.Join(*dir, "pki", role, "obfs.key"), key, 0600); e != nil {
				return e
			}
		}
		cfg := serverConfig{net.JoinHostPort("0.0.0.0", strconv.Itoa(*port)), *target, filepath.Join(*dir, "pki", "server"), "/var/log/translator/server.log"}
		if e := writeJSON(filepath.Join(*dir, "server.json"), cfg); e != nil {
			return e
		}
		return exportClientBundle(filepath.Join(*dir, "pki", "client"), net.JoinHostPort(*host, strconv.Itoa(*port)), filepath.Join(*dir, "client-bundle.zip"), "")
	case "server":
		cfg := f.String("config", "/etc/translator/server.json", "server configuration")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		var c serverConfig
		if e := readJSON(*cfg, &c); e != nil {
			return e
		}
		if _, e := validEndpoint(c.Target, true); e != nil {
			return e
		}
		if e := os.MkdirAll(filepath.Dir(c.Log), 0700); e != nil {
			return e
		}
		file, e := openBoundedLog(c.Log, 2<<20)
		if e != nil {
			return e
		}
		defer file.Close()
		sink := &shortLogWriter{file}
		log.SetOutput(sink)
		hopEventLogger = func(s string, a ...any) { fmt.Fprintf(sink, s+"\n", a...) }
		return serveVPN(ctx, c.Listen, c.Target, c.Credentials)
	}
	return fmt.Errorf("unknown command")
}
func validateClientCredentials(dir, host string) error {
	cfg, e := loadTLS(dir, host)
	if e != nil {
		return fmt.Errorf("invalid client credentials: %w", e)
	}
	leaf, e := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if e != nil {
		return e
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: cfg.RootCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return fmt.Errorf("client certificate verification failed: %w", e)
	}
	_, e = loadObfsKey(dir)
	return e
}
func exportClientBundle(pki, server, out, profile string) error {
	cfg := defaultClientConfig(server)
	if e := cfg.validate(); e != nil {
		return e
	}
	host, _, _ := net.SplitHostPort(server)
	if e := validateClientCredentials(pki, host); e != nil {
		return e
	}
	if e := os.MkdirAll(filepath.Dir(out), 0700); e != nil {
		return e
	}
	file, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	z := zip.NewWriter(file)
	put := func(name string, b []byte) error {
		w, e := z.Create(name)
		if e == nil {
			_, e = w.Write(b)
		}
		return e
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	e = put("client.json", b)
	for _, name := range []string{"ca.pem", "cert.pem", "key.pem", "obfs.key"} {
		if e != nil {
			break
		}
		b, e = os.ReadFile(filepath.Join(pki, name))
		if e == nil {
			e = put("credentials/"+name, b)
		}
	}
	if e == nil && profile != "" {
		b, e = os.ReadFile(profile)
		if e == nil {
			e = put("Local-Profile.txt", b)
		}
	}
	if closeErr := z.Close(); e == nil {
		e = closeErr
	}
	if closeErr := file.Close(); e == nil {
		e = closeErr
	}
	return e
}
func importClientBundle(bundle, configPath string) error {
	z, e := zip.OpenReader(bundle)
	if e != nil {
		return e
	}
	defer z.Close()
	allowed := map[string]bool{"client.json": true, "Local-Profile.txt": true, "credentials/ca.pem": true, "credentials/cert.pem": true, "credentials/key.pem": true, "credentials/obfs.key": true}
	entries := map[string][]byte{}
	total := 0
	for _, f := range z.File {
		if !allowed[f.Name] || entries[f.Name] != nil || f.UncompressedSize64 > 65536 {
			return fmt.Errorf("invalid bundle entry")
		}
		r, e := f.Open()
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(r, 65537))
		r.Close()
		if e != nil || len(b) > 65536 {
			return fmt.Errorf("bundle entry too large")
		}
		total += len(b)
		if total > 256<<10 {
			return fmt.Errorf("bundle too large")
		}
		entries[f.Name] = b
	}
	var cfg clientConfig
	if e = json.Unmarshal(entries["client.json"], &cfg); e != nil {
		return e
	}
	if e = cfg.validate(); e != nil {
		return e
	}
	if cfg.Credentials != "credentials" || cfg.DataDir != "data" {
		return fmt.Errorf("bundle paths must be relative defaults")
	}
	root := filepath.Dir(configPath)
	if e = secureAppDirectory(root); e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(root, "pair-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	for _, name := range []string{"ca.pem", "cert.pem", "key.pem", "obfs.key"} {
		b, ok := entries["credentials/"+name]
		if !ok {
			return fmt.Errorf("bundle credentials missing")
		}
		if e = os.WriteFile(filepath.Join(tmp, name), b, 0600); e != nil {
			return e
		}
	}
	host, _, _ := net.SplitHostPort(cfg.Server)
	if e = validateClientCredentials(tmp, host); e != nil {
		return e
	}
	// Keep previous credentials for a manual rollback; never silently replace a running instance.
	dest := filepath.Join(root, "credentials")
	if _, e = os.Stat(dest); e == nil {
		return fmt.Errorf("credentials already exist; use a new configuration directory")
	}
	if e = os.Rename(tmp, dest); e != nil {
		return e
	}
	if b := entries["Local-Profile.txt"]; len(b) > 0 {
		if e = os.WriteFile(filepath.Join(root, "Local-Profile.txt"), b, 0600); e != nil {
			return e
		}
	}
	return writeJSON(configPath, cfg)
}

type shortLogWriter struct{ io.Writer }

func (w *shortLogWriter) Write(p []byte) (int, error) {
	original := len(p)
	s := strings.ReplaceAll(string(p), "\x1b", "")
	if len(s) > 384 {
		s = s[:384] + "\n"
	}
	_, e := w.Writer.Write([]byte(s))
	return original, e
}
