package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientBundleRoundTripAndNoOverwrite(t *testing.T) {
	root := t.TempDir()
	pki := filepath.Join(root, "pki")
	if e := createPKI(pki, "192.0.2.10"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(pki, "client", "obfs.key"), make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	bundle := filepath.Join(root, "bundle.zip")
	if e := exportClientBundle(filepath.Join(pki, "client"), "192.0.2.10:8444", bundle, ""); e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(root, "installed", "client.json")
	if e := importClientBundle(bundle, cfg); e != nil {
		t.Fatal(e)
	}
	var c clientConfig
	if e := readJSON(cfg, &c); e != nil {
		t.Fatal(e)
	}
	if e := c.validate(); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(root, "installed", "credentials", "key.pem"))
	if e := importClientBundle(bundle, cfg); e == nil {
		t.Fatal("existing pairing overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(root, "installed", "credentials", "key.pem"))
	if !bytes.Equal(before, after) {
		t.Fatal("existing private key changed")
	}
}
func TestClientBundleRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "bad.zip")
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	z := zip.NewWriter(f)
	w, _ := z.Create("../outside")
	w.Write([]byte("bad"))
	z.Close()
	f.Close()
	if e = importClientBundle(path, filepath.Join(root, "app", "client.json")); e == nil {
		t.Fatal("unsafe bundle accepted")
	}
	if _, e = os.Stat(filepath.Join(root, "outside")); !os.IsNotExist(e) {
		t.Fatal("unsafe file written")
	}
}
func TestPanelMemoryAndDiskRemainBounded(t *testing.T) {
	root := t.TempDir()
	file, e := openBoundedLog(filepath.Join(root, "client.log"), 1024)
	if e != nil {
		t.Fatal(e)
	}
	p := &clientPanel{file: file}
	for i := 0; i < 10000; i++ {
		if i%10 == 0 {
			p.Write([]byte("VPN shared session established"))
		} else {
			p.Write([]byte("VPN stream opened " + strings.Repeat("x", 500)))
		}
	}
	file.Close()
	if len(p.events) != 128 || len(p.basic) != 64 {
		t.Fatal("unbounded event buffers")
	}
	entries, _ := filepath.Glob(filepath.Join(root, "client.log*"))
	if len(entries) > 3 {
		t.Fatal("unbounded log count")
	}
	for _, name := range entries {
		s, _ := os.Stat(name)
		if s.Size() > 1024 {
			t.Fatal("unbounded log size")
		}
	}
	for _, details := range []bool{false, true} {
		p.details = details
		s := appStats{state: "Connected", generation: 1}
		for i := 0; i < 100; i++ {
			s.ports = append(s.ports, appPort{"60000", "ready", 3, 100, 200})
		}
		frame := p.frame(defaultClientConfig("192.0.2.10:8444"), s, 300, 10, time.Second, 80, 25)
		if strings.Count(frame, "\n") > 24 {
			t.Fatal("panel scrolls beyond terminal height")
		}
		if !strings.Contains(frame, "[D] Details") {
			t.Fatal("panel controls missing")
		}
	}
}
func TestConfigurationRejectsUnsafeEndpoints(t *testing.T) {
	c := defaultClientConfig("192.0.2.10:8444")
	c.Listen = "0.0.0.0:10080"
	if c.validate() == nil {
		t.Fatal("public local listener accepted")
	}
	c = defaultClientConfig("bad';command:8444")
	if c.validate() == nil {
		t.Fatal("invalid server accepted")
	}
	c = defaultClientConfig("192.0.2.10:8444")
	c.DataDir = "../outside"
	if c.validate() == nil {
		t.Fatal("configuration directory escaped")
	}
	c = defaultClientConfig("192.0.2.10:8444")
	b, _ := json.Marshal(c)
	if len(b) > 65536 {
		t.Fatal("unexpected configuration size")
	}
}
