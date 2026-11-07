package desktopui

import "testing"

func TestLaunchTargetCannotInjectOrLeaveLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "192.0.2.3:3389", "[::1]:80", "127.0.0.1:22 /admin", "http://127.0.0.1:80", "127.0.0.2:22"} {
		if _, _, err := launchTarget("rdp", address, ""); err == nil {
			t.Fatalf("accepted %q", address)
		}
	}
	for _, name := range []string{"", "-oProxyCommand=x", "user & calc", "a\"b", "a\nb", "a@evil", "a\\b"} {
		if _, _, err := launchTarget("ssh", "127.0.0.1:11122", name); err == nil {
			t.Fatalf("accepted username %q", name)
		}
	}
	f, a, err := launchTarget("ssh", "127.0.0.1:11122", "root-user")
	if err != nil || f != "OpenSSH\\ssh.exe" || a != "-p 11122 root-user@127.0.0.1" {
		t.Fatalf("%q %q %v", f, a, err)
	}
	f, a, err = launchTarget("http", "127.0.0.1:18080", "")
	if err != nil || f != "http://127.0.0.1:18080/" || a != "" {
		t.Fatal("HTTP action")
	}
}
