//go:build windows

package desktopui

import (
	"math"
	"testing"
)

func TestInitialWindowFitsWorkArea(t *testing.T) {
	for _, tc := range []struct {
		name string
		work rect
		dpi  int32
		want rect
	}{
		{"VM taskbar", rect{0, 0, 1313, 763}, 96, rect{176, 31, 1136, 731}},
		{"left taskbar", rect{48, 0, 1313, 803}, 96, rect{200, 51, 1160, 751}},
		{"small screen", rect{0, 0, 640, 480}, 96, rect{0, 0, 640, 480}},
		{"narrow screen", rect{0, 0, 600, 900}, 96, rect{0, 100, 600, 800}},
		{"negative monitor", rect{-1920, -1080, 0, -40}, 96, rect{-1440, -910, -480, -210}},
		{"150 percent small work area", rect{0, 0, 1366, 728}, 144, rect{0, 0, 1366, 728}},
		{"200 percent large screen", rect{0, 0, 3840, 2080}, 192, rect{960, 340, 2880, 1740}},
		{"signed coordinate limits", rect{math.MinInt32, math.MinInt32, math.MaxInt32, math.MaxInt32}, 96, rect{-481, -351, 479, 349}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := application{dpi: tc.dpi}
			got, ok := centeredWindowBounds(tc.work, point{a.s(960), a.s(700)})
			if !ok || got != tc.want {
				t.Fatalf("initial bounds = %+v, %t; want %+v", got, ok, tc.want)
			}
			if got.left < tc.work.left || got.top < tc.work.top || got.right > tc.work.right || got.bottom > tc.work.bottom {
				t.Fatal("window extends beyond work area")
			}
			minimum, ok := windowSizeWithin(tc.work, point{a.s(780), a.s(620)})
			if !ok || minimum.x > got.right-got.left || minimum.y > got.bottom-got.top {
				t.Fatal("minimum track size exceeds the fitted window")
			}
		})
	}
}

func TestWindowGeometryRejectsInvalidBounds(t *testing.T) {
	for _, work := range []rect{{}, {100, 0, 99, 700}, {0, 1, 960, 1}} {
		if _, ok := centeredWindowBounds(work, point{960, 700}); ok {
			t.Fatal("invalid work area accepted")
		}
	}
	for _, requested := range []point{{}, {-1, 700}, {960, 0}} {
		if _, ok := centeredWindowBounds(rect{0, 0, 1313, 763}, requested); ok {
			t.Fatal("invalid requested size accepted")
		}
	}
}
