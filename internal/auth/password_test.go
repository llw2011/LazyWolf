package auth

import (
	"strings"
	"testing"
)

var cheap = Params{Memory: 64, Time: 1, Threads: 1}

func TestHashVerify(t *testing.T) {
	pw := []byte("correct horse battery")
	h, err := Hash(pw, cheap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h, string(pw)) || !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected encoding %q", h)
	}
	if ok, err := Verify(h, pw); !ok || err != nil {
		t.Fatalf("verify own password: %v %v", ok, err)
	}
	if ok, _ := Verify(h, []byte("correct horse batterY")); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := Hash(pw, cheap)
	if h2 == h {
		t.Fatal("salt not random")
	}
	if err := Check(h); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejects(t *testing.T) {
	good, _ := Hash([]byte("correct horse battery"), cheap)
	f := strings.Split(good, "$")
	for _, bad := range []string{
		"", "nope", "$argon2i$v=19$m=64,t=1,p=1$" + f[4] + "$" + f[5],
		"$argon2id$v=16$m=64,t=1,p=1$" + f[4] + "$" + f[5],
		"$argon2id$v=19$m=4194304,t=1,p=1$" + f[4] + "$" + f[5], // 4 GiB
		"$argon2id$v=19$m=64,t=99,p=1$" + f[4] + "$" + f[5],
		"$argon2id$v=19$m=64,t=1,p=0$" + f[4] + "$" + f[5],
		"$argon2id$v=19$t=1,m=64,p=1$" + f[4] + "$" + f[5],
		"$argon2id$v=19$m=64,t=1,p=1,x=1$" + f[4] + "$" + f[5],
		"$argon2id$v=19$m=64,t=1,p=1$$" + f[5],
		"$argon2id$v=19$m=64,t=1,p=1$" + f[4] + "$AAAA",
	} {
		if Check(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
		if ok, err := Verify(bad, []byte("x")); ok || err == nil {
			t.Errorf("verify accepted %q", bad)
		}
	}
}

func TestPolicy(t *testing.T) {
	for _, bad := range []string{"", "short", "elevenchars", "            ", strings.Repeat("a", MaxPasswordBytes+1), "abcdefghijk\xff"} {
		if err := CheckPolicy([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("error echoes the password")
		}
	}
	for _, ok := range []string{"twelve chars", "密码密码密码密码密码密码", strings.Repeat("a", MaxPasswordBytes)} {
		if err := CheckPolicy([]byte(ok)); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
}
