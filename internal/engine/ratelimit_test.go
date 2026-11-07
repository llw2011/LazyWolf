package engine

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(time.Minute, 3, 5*time.Minute)
	l.now = func() time.Time { return now }
	for i := range 3 {
		if ok, tr := l.allow("d", "s"); !ok || tr {
			t.Fatalf("flow %d refused", i)
		}
	}
	if ok, tr := l.allow("d", "s"); ok || !tr {
		t.Fatalf("4th flow: ok=%v tripped=%v, want refused+tripped", ok, tr)
	}
	if ok, tr := l.allow("d", "s"); ok || tr {
		t.Fatal("during cooldown: want refused, not tripped again")
	}
	if ok, _ := l.allow("d", "other"); !ok {
		t.Fatal("other service affected")
	}
	if ok, _ := l.allow("e", "s"); !ok {
		t.Fatal("other device affected")
	}
	now = now.Add(5*time.Minute + time.Second)
	if ok, _ := l.allow("d", "s"); !ok {
		t.Fatal("still refused after cooldown")
	}
	// A new window resets the count.
	now = now.Add(2 * time.Minute)
	for i := range 3 {
		if ok, _ := l.allow("d", "s"); !ok {
			t.Fatalf("new window flow %d refused", i)
		}
	}
	l.forget(func(dev string) bool { return dev != "d" })
	if _, ok := l.m[grantKey{"d", "s"}]; ok {
		t.Fatal("forget kept revoked device")
	}
	var nilL *limiter
	if ok, _ := nilL.allow("d", "s"); !ok {
		t.Fatal("nil limiter refused")
	}
}
