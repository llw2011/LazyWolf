//go:build windows

package paths

import "testing"

func TestEvalSDDL(t *testing.T) {
	const u = "S-1-5-21-1-2-3-1001"
	cases := []struct {
		sddl string
		ok   bool
	}{
		{"D:PAI(A;OICI;FA;;;" + u + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
		{"D:P(A;OICI;FA;;;" + u + ")", true},
		{"D:AI(A;OICI;FA;;;" + u + ")(A;OICIID;FA;;;SY)", false},                 // inherits
		{"D:PAI(A;OICI;FA;;;" + u + ")(A;OICI;0x1200a9;;;BU)", false},            // Users
		{"D:PAI(A;OICI;FA;;;" + u + ")(A;OICI;FA;;;S-1-5-21-9-9-9-1002)", false}, // other user
		{"D:PAI(D;OICI;FA;;;WD)(A;OICI;FA;;;" + u + ")", true},                   // deny only narrows
		{"O:BA", false},
		// 188-style: Restrict wrote the RID-500 SID, Windows read it back as LA.
		{"D:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
	}
	for _, c := range cases {
		if ok, _ := evalSDDL(c.sddl, u, true); ok != c.ok {
			t.Errorf("evalSDDL(%q) = %v, want %v", c.sddl, ok, c.ok)
		}
	}
}

func TestEvalSDDLAllowsLocalAdministratorAlias(t *testing.T) {
	user := "S-1-5-21-819188059-3031071792-957079376-500"
	sddl := "D:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	ok, detail := evalSDDL(sddl, user, true)
	if !ok {
		t.Fatalf("built-in Administrator alias LA should be accepted: %s", detail)
	}
}

func TestEvalSDDLFileAccess(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	const inherited = "(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;" + user + ")"
	for _, c := range []struct {
		sddl string
		want bool
	}{
		{"D:AI" + inherited, true},
		{"D:P(A;;FA;;;SY)(A;;FA;;;BA)", true},
		{"D:AI(D;;FR;;;WD)" + inherited, true},
		{"D:AI(A;;FR;;;BU)" + inherited, false},
		{"D:AI" + inherited + "(A;ID;FR;;;WD)", false},
		{"D:P(A;;FR;;;S-1-5-21-1-2-3-1002)", false},
		{"D:NO_ACCESS_CONTROL", false},
		{"D:", false},
	} {
		if ok, _ := evalSDDL(c.sddl, user, false); ok != c.want {
			t.Errorf("file access %q = %v, want %v", c.sddl, ok, c.want)
		}
	}
}
