package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestVPNLogRotationIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn.log")
	w, e := openBoundedLog(path, 128)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 50; i++ {
		if _, e = w.Write(bytes.Repeat([]byte{byte(i)}, 31)); e != nil {
			t.Fatal(e)
		}
	}
	w.Close()
	files, e := filepath.Glob(path + "*")
	if e != nil || len(files) != 3 {
		t.Fatal("rotation files", files, e)
	}
	for _, f := range files {
		s, e := os.Stat(f)
		if e != nil || s.Size() > 128 {
			t.Fatal("unbounded log", f, e)
		}
	}
	last, e := os.ReadFile(path)
	if e != nil || !bytes.HasSuffix(last, bytes.Repeat([]byte{49}, 31)) {
		t.Fatal("latest diagnostic record lost", e)
	}
}
func TestLoweredLogLimitBoundsExistingBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.log")
	for _, p := range []string{path, path + ".1", path + ".2"} {
		if e := os.WriteFile(p, bytes.Repeat([]byte("x"), 4096), 0600); e != nil {
			t.Fatal(e)
		}
	}
	w, e := openBoundedLog(path, 128)
	if e != nil {
		t.Fatal(e)
	}
	w.Close()
	for _, p := range []string{path, path + ".1", path + ".2"} {
		s, e := os.Stat(p)
		if e != nil || s.Size() > 128 {
			t.Fatal("existing log exceeds configured bound", e)
		}
	}
}
