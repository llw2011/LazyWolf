//go:build windows

package singlepage

import (
	"testing"
	"time"
)

func TestDashboardResourceBudget(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, dashboard := range []bool{false, true} {
		d := livePage{dashboard: dashboard}
		for range 128 {
			if !d.admitResource(start) {
				t.Fatal("initial asset budget was reduced")
			}
		}
		if d.admitResource(start.Add(time.Second)) != dashboard {
			t.Fatal("refill applied to the wrong window type")
		}
		if dashboard && (!d.admitResource(start.Add(time.Second)) || d.admitResource(start.Add(time.Second))) {
			t.Fatal("dashboard burst was not bounded")
		}
	}
}
