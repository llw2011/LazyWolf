package privacycatalog

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuiltinExactMatchesAndSampleScopes(t *testing.T) {
	c, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, category := range []string{"carrier-registration", "system-update", "diagnostics", "preinstalled-sdk"} {
		found := false
		for _, rule := range c.Rules {
			if rule.Category == category {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing public evidence category %s", category)
		}
	}
	const pkg = "com.mobiletools.systemhelper"
	states := map[string]bool{}
	for _, rule := range Match(pkg) {
		states[rule.Confidence] = true
	}
	if !states[ReportedTransfer] || !states[ReviewLead] {
		t.Fatalf("missing scoped public findings for %s: %v", pkg, states)
	}
	if len(Match("com.miui.analytics")) == 0 {
		t.Fatal("existing review lead missing")
	}
	for _, name := range []string{"", pkg + ".fake", "com.miui", "COM.MIUI.ANALYTICS", "com.oplus.unknown"} {
		if len(Match(name)) != 0 {
			t.Fatalf("inferred unsupported package %q", name)
		}
	}
	first := Builtin().Rules[0]
	Builtin().Rules[0].Title.Zh = "changed"
	Match(pkg)[0].Reason.En = "changed"
	if Builtin().Rules[0] != first || Match(pkg)[0].Reason.En == "changed" {
		t.Fatal("caller changed embedded evidence")
	}
}

func TestOplusDataServiceStaticLead(t *testing.T) {
	const id = "oplus-device-data-service"
	const pkg = "com.oplus.statistics.rom"
	const report = "https://github.com/tomac4t/coloros-privacy-audit/blob/0e1fddfed820e990bbf9b7707b03623334535915/report-phase5-purpose-and-destination.md"
	for _, other := range []string{"com.oplus.statistics", pkg + ".extra"} {
		for _, rule := range Match(other) {
			if rule.ID == id {
				t.Fatalf("applied static sample to unrelated package %q", other)
			}
		}
	}
	for _, rule := range Match(pkg) {
		if rule.ID != id {
			continue
		}
		if rule.Confidence != ReviewLead || rule.Category != "diagnostics" || rule.Source.URL != report {
			t.Fatalf("wrong evidence classification or source for %s", pkg)
		}
		for _, scope := range []string{rule.Scope.Zh, rule.Scope.En} {
			if !strings.Contains(scope, "5.8.62.00") || !strings.Contains(scope, "530806200") {
				t.Fatalf("missing analyzed version in %q", scope)
			}
		}
		return
	}
	t.Fatalf("missing static sample for %s", pkg)
}

func TestCarrierSMSRegistrationLeads(t *testing.T) {
	for _, pkg := range []string{"com.huawei.android.AutoRegSms", "com.hihonor.android.AutoRegSms"} {
		rules := Match(pkg)
		if len(rules) != 1 || len(Match(strings.ToLower(pkg))) != 0 {
			t.Fatalf("expected one exact package match for %s", pkg)
		}
		r := rules[0]
		if r.Category != "carrier-registration" || r.Confidence != ReviewLead ||
			!strings.Contains(r.Source.URL, "/Eynnzerr/TelemetryCleaner/blob/94aadefd6b1bec80552be86634acb1bc779375af/") ||
			!strings.Contains(r.Impact.Zh, "短信") || !strings.Contains(r.Impact.En, "SMS") {
			t.Fatalf("missing scope or misleading evidence for %s", pkg)
		}
	}
}

func TestCatalogRequiresScopeSourceAndExplicitPackage(t *testing.T) {
	c := Builtin()
	c.Rules = c.Rules[:1]
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string][]byte{
		"trailing data":     append(bytes.Clone(raw), []byte(` {}`)...),
		"previous catalog":  bytes.Replace(raw, []byte(`"schema":2`), []byte(`"schema":1`), 1),
		"unknown field":     bytes.Replace(raw, []byte(`"scope":`), []byte(`"command":"run","scope":`), 1),
		"missing scope":     bytes.Replace(raw, []byte(`"scope":`), []byte(`"Scope":`), 1),
		"missing package":   bytes.Replace(raw, []byte(`"package":`), []byte(`"other":`), 1),
		"null package":      bytes.Replace(raw, []byte(`"package":"`+c.Rules[0].Package+`"`), []byte(`"package":null`), 1),
		"wildcard":          bytes.Replace(raw, []byte(`"package":"`+c.Rules[0].Package+`"`), []byte(`"package":"com.sample.*"`), 1),
		"unbounded verdict": bytes.Replace(raw, []byte(c.Rules[0].Confidence), []byte("confirmed-leak"), 1),
		"insecure source":   bytes.Replace(raw, []byte("https://"), []byte("http://"), 1),
		"URL credentials":   bytes.Replace(raw, []byte("https://"), []byte("https://test@"), 1),
		"hostless source":   bytes.Replace(raw, []byte("https://"), []byte("https:///"), 1),
	} {
		if _, err := Decode(item); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	cloned := c.Rules[0]
	cloned.ID += "-second"
	c.Rules = append(c.Rules, cloned)
	raw, _ = json.Marshal(c)
	if _, err = Decode(raw); err == nil {
		t.Fatal("accepted duplicated source and sample")
	}
	c.Rules[0].Package = ""
	raw, _ = json.Marshal(c)
	parsed, err := Decode(raw)
	if err != nil || len(parsed.Match("")) != 0 || len(parsed.Match(cloned.Package)) != 1 {
		t.Fatalf("research-only record affected identity lookup: %v", err)
	}
	c.Rules[0].ID = cloned.ID
	raw, _ = json.Marshal(c)
	if _, err = Decode(raw); err == nil {
		t.Fatal("accepted duplicated record ID")
	}
	if validText(strings.Repeat("字", 1025), 1024) || validText("a\nb", 1024) {
		t.Fatal("accepted invalid display text")
	}
}
