package clientserviceid

import "testing"

func TestIDMatchesInstalledFormat(t *testing.T) {
	const want = "2bc18de181ad9b26790522cdecb359a43f39e4011b5281ac80053456ac48bf1a"
	if ID("DATA/old/..", "Home") != want || ID("data", "home") != want {
		t.Fatal("profile identifier is incompatible with the installer")
	}
	if ID("data", "work") == want || ID("other", "home") == want ||
		ID("data", "home") == ID("datah", "ome") {
		t.Fatal("identifier must include both root and name")
	}
}
