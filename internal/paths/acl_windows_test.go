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
	}
	for _, c := range cases {
		if ok, _ := evalSDDL(c.sddl, u); ok != c.ok {
			t.Errorf("evalSDDL(%q) = %v, want %v", c.sddl, ok, c.ok)
		}
	}
}
