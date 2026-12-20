//go:build windows

package localupdate

import (
	"errors"
	"strings"
	"testing"

	"lazywolf/internal/ota"
)

func TestLocalPublicationPointer(t *testing.T) {
	id := strings.Repeat("a0", 32)
	if got, err := parseID([]byte(id)); err != nil || got != id {
		t.Fatal("valid release refused")
	}
	if got, err := parseID([]byte("!" + id)); got != "" || !errors.Is(err, ota.ErrNoUpdate) {
		t.Fatal("stopped release offered")
	}
	for _, v := range []string{"", "!", "!!" + id, id + "\n", strings.ToUpper(id), id[:63], id + "0", "../" + id[3:], id[:63] + "z"} {
		if got, err := parseID([]byte(v)); got != "" || !errors.Is(err, ota.ErrInvalid) {
			t.Fatal("invalid pointer accepted")
		}
	}
}
