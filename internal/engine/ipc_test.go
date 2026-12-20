package engine

import (
	"errors"
	"strings"
	"testing"

	"lazywolf/internal/store"
)

func TestIpcText(t *testing.T) {
	priv, _ := mustKeyPair(t)
	got := string(appendInterfaceConfig(nil, &priv, 51888))
	want := "private_key=" + secretForms(priv[:])[0] + "\nlisten_port=51888\n"
	if got != want {
		t.Fatal("interface config text mismatch")
	}

	f := newFakeSource()
	_, pa := mustKeyPair(t)
	_, pb := mustKeyPair(t)
	psa, psb := mustPSK(t), mustPSK(t)
	f.addDevice("a", "alice", "10.66.66.2", pa, psa, store.StatusActive)
	f.addDevice("b", "bob", "10.66.66.3", pb, psb, store.StatusActive)
	v := f.EngineView()
	s := buildSnapshot(&v, srv, allLocal)
	want1 := desiredPeers(s, v.PSKs)
	if len(want1) != 2 {
		t.Fatalf("desired peers = %d", len(want1))
	}
	rm, up := peerDiff(nil, want1)
	if len(rm) != 0 || len(up) != 2 {
		t.Fatalf("diff from empty: rm=%d up=%d", len(rm), len(up))
	}
	txt := string(buildPeerConfig(rm, up, want1, s, v.PSKs))
	for _, line := range []string{
		"public_key=" + secretForms(pa[:])[0] + "\npreshared_key=" + secretForms(psa[:])[0] + "\nreplace_allowed_ips=true\nallowed_ip=10.66.66.2/32\n",
		"public_key=" + secretForms(pb[:])[0] + "\npreshared_key=" + secretForms(psb[:])[0] + "\nreplace_allowed_ips=true\nallowed_ip=10.66.66.3/32\n",
	} {
		if !strings.Contains(txt, line) {
			t.Fatal("peer block missing from IpcSet text")
		}
	}
	if strings.Count(txt, "allowed_ip=") != 2 || strings.Contains(txt, "remove=") {
		t.Fatal("unexpected IpcSet lines")
	}

	// No change → empty diff.
	if rm, up := peerDiff(want1, want1); len(rm)+len(up) != 0 {
		t.Fatal("identical sets produced a diff")
	}

	// Revoke b, rotate a's PSK → remove b, update a.
	psa2 := mustPSK(t)
	f.setStatus("b", store.StatusRevoked)
	f.update(func(v *store.EngineView) { v.PSKs["a"] = psa2 })
	v2 := f.EngineView()
	s2 := buildSnapshot(&v2, srv, allLocal)
	want2 := desiredPeers(s2, v2.PSKs)
	rm, up = peerDiff(want1, want2)
	if len(rm) != 1 || rm[0] != pb || len(up) != 1 || up[0] != pa {
		t.Fatalf("diff after revoke: rm=%v up=%v", len(rm), len(up))
	}
	txt = string(buildPeerConfig(rm, up, want2, s2, v2.PSKs))
	if !strings.Contains(txt, "public_key="+secretForms(pb[:])[0]+"\nremove=true\n") {
		t.Fatal("removal block missing")
	}
	if !strings.Contains(txt, "preshared_key="+secretForms(psa2[:])[0]) {
		t.Fatal("rotated PSK not applied")
	}
}

func TestScrub(t *testing.T) {
	_, pub := mustKeyPair(t)
	psk := mustPSK(t)
	err := errors.New("failed: " + secretForms(psk[:])[0] + " and " + pub.String())
	got := scrub(err).Error()
	assertNoSecrets(t, got, psk[:], pub[:])
	if !strings.Contains(got, "[key]") {
		t.Fatalf("scrubbed message = %q", got)
	}
	if scrub(nil) != nil {
		t.Fatal("scrub(nil) != nil")
	}
}
