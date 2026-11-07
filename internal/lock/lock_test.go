package lock

import (
	"errors"
	"testing"
)

func TestSecondAcquireFails(t *testing.T) {
	p := Path(t.TempDir())
	if h, err := Held(p); err != nil || h {
		t.Fatalf("Held before acquire = %v, %v", h, err)
	}
	l1, err := Acquire(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(p); !errors.Is(err, ErrHeld) {
		t.Fatalf("second Acquire while held: %v, want ErrHeld", err)
	}
	if h, err := Held(p); err != nil || !h {
		t.Fatalf("Held while held = %v, %v", h, err)
	}
	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l1.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
	if h, err := Held(p); err != nil || h {
		t.Fatalf("Held after release = %v, %v", h, err)
	}
	l2, err := Acquire(p)
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	l2.Release()
}
