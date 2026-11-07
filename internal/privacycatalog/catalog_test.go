package privacycatalog

import (
	"bytes"
	"testing"
)

func TestBuiltinContainsReviewLeadsOnly(t *testing.T) {
	c, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 5 {
		t.Fatalf("unexpected package/category review count: %d", len(c.Rules))
	}
	if len(Match("com.miui.analytics")) != 1 {
		t.Fatal("exact candidate not found")
	}
	for _, s := range []string{"com.miui.analytics.fake", "com.miui", "COM.MIUI.ANALYTICS", "com.oplus.unknown"} {
		if len(Match(s)) != 0 {
			t.Fatalf("inferred unsupported package %s", s)
		}
	}
	c.Rules[0].Package = "changed"
	if len(Match("com.miui.analytics")) != 1 {
		t.Fatal("catalog mutated by caller")
	}
}

func TestCatalogRejectsInvalidRulesAndTrailingInput(t *testing.T) {
	cases := [][]byte{
		append(append([]byte{}, data...), []byte(` {}`)...),
		bytes.Replace(data, []byte(`"schema": 1`), []byte(`"schema": 2`), 1),
		bytes.Replace(data, []byte(`"package-name-only"`), []byte(`"confirmed-leak"`), 1),
		bytes.Replace(data, []byte(`"com.miui.analytics"`), []byte(`"com.miui.*"`), 1),
		bytes.Replace(data, []byte(`"com.miui.misightservice"`), []byte(`"com.miui.analytics"`), 1),
	}
	for i, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Fatalf("accepted invalid catalog %d", i)
		}
	}
}
