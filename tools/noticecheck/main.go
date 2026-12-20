// Command noticecheck checks reviewed source texts and shipped payloads without executing them.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/modfile"

	legal "lazywolf"
)

const notices = "THIRD-PARTY-NOTICES.txt"

func main() {
	if err := checkSource(); err != nil {
		fmt.Fprintln(os.Stderr, "noticecheck:", err)
		os.Exit(1)
	}
	for i, file := range os.Args[1:] {
		if err := checkArtifact(file); err != nil {
			fmt.Fprintf(os.Stderr, "noticecheck: input %d: %v\n", i+1, err)
			os.Exit(1)
		}
	}
	fmt.Printf("noticecheck: reviewed licenses and %d payload(s) OK\n", len(os.Args)-1)
}

func listed(path, version, component string) bool {
	for _, line := range strings.Split(legal.ThirdPartyNotices, "\n") {
		scope, found := strings.CutPrefix(line, path+" "+version+"  [")
		if found && strings.HasSuffix(scope, "]") {
			return component == "" || strings.Contains(", "+strings.TrimSuffix(scope, "]")+", ", ", "+component+", ")
		}
	}
	return false
}

func checkSource() error {
	sums, err := os.ReadFile("LICENSES/reviewed.sha256.txt")
	if err != nil {
		return err
	}
	expected := fmt.Sprintf("%x  LICENSE\n%x  %s\n", sha256.Sum256([]byte(legal.License)), sha256.Sum256([]byte(legal.ThirdPartyNotices)), notices)
	if string(sums) != expected {
		return fmt.Errorf("review licensing changes and update LICENSES/reviewed.sha256.txt")
	}
	data, err := os.ReadFile("go.mod")
	if err != nil {
		return err
	}
	m, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return err
	}
	if len(m.Replace) > 0 {
		return fmt.Errorf("review module replacements before release")
	}
	for _, dep := range m.Require {
		if !listed(dep.Mod.Path, dep.Mod.Version, "") {
			return fmt.Errorf("review missing module notice for %s %s", dep.Mod.Path, dep.Mod.Version)
		}
	}
	for _, name := range []string{"internal/privacycatalog/assets/NOIR-NOTICE.txt", "android/app/src/main/assets/licenses/zxing-LICENSE.txt", "android/app/src/main/assets/licenses/zxing-NOTICE.txt", "LICENSES/Apache-2.0.txt"} {
		raw, err := os.ReadFile(name)
		if err != nil || len(raw) == 0 || !strings.Contains(strings.Join(strings.Fields(legal.ThirdPartyNotices), " "), strings.Join(strings.Fields(string(raw)), " ")) {
			return fmt.Errorf("missing or outdated notice for %s", name)
		}
	}
	for _, name := range []string{"README.md", "README.zh-CN.md", "website/index.html", "installer/lazywolf-server.iss"} {
		data, err := os.ReadFile(name)
		if err != nil || !bytes.Contains(data, []byte(notices)) {
			return fmt.Errorf("missing notice reference in %s", name)
		}
	}
	return nil
}

func checkGo(data []byte, android bool) error {
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("cannot read embedded Go build information")
	}
	if !strings.Contains(legal.ThirdPartyNotices, "Go "+strings.TrimPrefix(info.GoVersion, "go")+" and Go modules") {
		return fmt.Errorf("review Go runtime version %s", info.GoVersion)
	}
	component := "Android"
	if !android {
		switch info.Path {
		case "lazywolf/cmd/lazywolf":
			component = "Home"
		case "lazywolf/cmd/lazywolf-desktop":
			component = "Desktop"
		case "lazywolf/cmd/lazywolf-relay":
			component = "Relay-Windows"
			if bytes.HasPrefix(data, []byte("\x7fELF")) {
				component = "Relay-Linux"
			}
		default:
			return fmt.Errorf("unknown program")
		}
		if !bytes.Contains(data, []byte(legal.License)) || !bytes.Contains(data, []byte(legal.ThirdPartyNotices)) {
			return fmt.Errorf("license texts missing or stale in %s", component)
		}
	}
	if len(info.Deps) == 0 {
		return fmt.Errorf("missing dependency information")
	}
	for _, dep := range info.Deps {
		if android && dep.Path == "lazywolf" {
			continue
		}
		if dep.Replace != nil || !listed(dep.Path, dep.Version, component) {
			return fmt.Errorf("review %s dependency %s %s", component, dep.Path, dep.Version)
		}
	}
	return nil
}

func checkArtifact(path string) error {
	if !strings.EqualFold(filepath.Ext(path), ".apk") {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return checkGo(data, false)
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer z.Close()
	want := map[string]string{"assets/licenses/LICENSE": legal.License, "assets/licenses/" + notices: legal.ThirdPartyNotices, "lib/arm64-v8a/libgojni.so": ""}
	seen := make(map[string]bool)
	for _, f := range z.File {
		expected, ok := want[f.Name]
		if !ok {
			if strings.HasSuffix(f.Name, ".so") {
				return fmt.Errorf("unreviewed Android native library")
			}
			continue
		}
		if seen[f.Name] || f.UncompressedSize64 > 128<<20 {
			return fmt.Errorf("duplicate or oversized Android payload")
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(r, (128<<20)+1))
		r.Close()
		if err != nil || len(data) > 128<<20 {
			return fmt.Errorf("invalid APK member")
		}
		if expected == "" {
			if err := checkGo(data, true); err != nil {
				return err
			}
		} else if string(data) != expected {
			return fmt.Errorf("wrong license in APK")
		}
		seen[f.Name] = true
	}
	if len(seen) != len(want) {
		return fmt.Errorf("missing licenses or native library in APK")
	}
	return nil
}
