//go:build windows

package localhostrole

import "testing"

func TestUpdateRootRejectsArbitraryData(t *testing.T) {
	const dir = "C:\\Program Files\\LazyWolf\\DATA"
	if !usesLocalData([]string{"-console", "127.0.0.1:7660", "-data", dir}, dir) || !usesLocalData([]string{"--data=" + dir}, dir) {
		t.Fatal("registered home rejected")
	}
	for _, args := range [][]string{nil, {"-data"}, {"-data", "C:\\other"}, {"-data", dir, "--data=" + dir}, {"-data", dir + "\\..\\other"}, {"--data=\\\\share\\DATA"}} {
		if usesLocalData(args, dir) {
			t.Fatal("unsafe directory accepted")
		}
	}
}
