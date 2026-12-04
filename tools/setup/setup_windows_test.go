package main

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestSetupRejectsUnexpectedPayload(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, _ := z.Create("../Translator.exe")
	f.Write([]byte("bad"))
	z.Close()
	if _, e := checkedPayload(b.Bytes()); e == nil {
		t.Fatal("unsafe installer path accepted")
	}
}
