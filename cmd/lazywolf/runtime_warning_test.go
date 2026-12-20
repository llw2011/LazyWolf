package main

import (
	"testing"
	"time"

	"lazywolf/internal/engine"
)

func TestConsoleStatusCarriesRateWarningWithoutPrivateTarget(t *testing.T) {
	at := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	input := engine.Status{RateWarnings: []engine.RateWarning{{At: at, DeviceName: "phone", ServiceName: "desktop", Cooldown: 5 * time.Minute}}}
	got := toConsoleStatus(input)
	if len(got.RateWarnings) != 1 || got.RateWarnings[0].DeviceName != "phone" || got.RateWarnings[0].ServiceName != "desktop" || got.RateWarnings[0].At != at || got.RateWarnings[0].CooldownSeconds != 300 {
		t.Fatalf("unexpected conversion: %+v", got.RateWarnings)
	}
	input.RateWarnings[0].DeviceName = "changed"
	if got.RateWarnings[0].DeviceName != "phone" {
		t.Fatal("conversion aliases engine status")
	}
}
