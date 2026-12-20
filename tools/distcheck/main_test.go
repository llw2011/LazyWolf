package main

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestDistributionMarkers(t *testing.T) {
	checks := markers("D:/test/project")
	for _, tc := range []struct{ sample, want string }{
		{`D:\Test\project\source`, "checkout path"},
		{"d:/TEST/project/src", "checkout path"},
		{`D:\\Users\\me\\build`, "profile path"},
		{"APP." + "DYNU.NET", "dynamic DNS"},
		{"https://site.example:443/lazywolf/home/", "site-specific homepage"},
		{"192." + "168.1.2", "LAN example or address"},
		{"-----BEGIN OPENSSH " + "PRIVATE KEY-----", "private key"},
		{"/lazywolf/home/ https://127.0.0.1:7660/ 192.0.2.1:443", ""},
	} {
		f := findings{}
		f.scan([]byte(tc.sample), checks)
		if tc.want == "" && len(f) != 0 || tc.want != "" && !f[tc.want] {
			t.Fatalf("expected %q, got %v", tc.want, f)
		}
	}
	f := findings{}
	f.scan(newMarker("", "D:/test/project/relative").wide, checks)
	if !f["checkout path"] {
		t.Fatal("missed UTF-16LE")
	}
	f.scan(newMarker("", "https://site.example:443/lazywolf/home/").wide, checks)
	if !f["site-specific homepage"] {
		t.Fatal("missed UTF-16LE site")
	}
}

func TestDistributionCompressedAPK(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, err := z.Create("lib/arm64-v8a/example.so")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strings.Repeat("D:/test/project/secret", 50))); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("D:/test/project")) {
		t.Fatal("fixture must be compressed")
	}
	r := bytes.NewReader(buf.Bytes())
	f := findings{}
	if err := f.inspect(r, r.Size(), true, markers("D:/test/project")); err != nil || !f["checkout path"] {
		t.Fatalf("archive scan: %v, %v", f, err)
	}
	if f.inspect(r, r.Size()-8, true, nil) == nil || f.inspect(r, maxBytes+1, true, nil) == nil {
		t.Fatal("truncated or oversized input accepted")
	}
}
