package wglog

import (
	"fmt"
	"strings"
	"testing"
)

func TestNewLoggerScrubsAndFilters(t *testing.T) {
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	hex := strings.Repeat("ab", 32)
	b64 := strings.Repeat("A", 43) + "="

	l := NewLogger(logf, false)
	l.Errorf("peer %s / %s failed", hex, b64)
	l.Verbosef("hidden %d", 1)
	if len(lines) != 1 || lines[0] != "wireguard: peer [key] / [key] failed" {
		t.Fatalf("lines %q", lines)
	}
	lines = nil
	NewLogger(logf, true).Verbosef("shown %s", hex)
	if len(lines) != 1 || lines[0] != "wireguard: shown [key]" {
		t.Fatalf("verbose lines %q", lines)
	}
}
