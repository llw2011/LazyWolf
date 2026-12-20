// Package privacycatalog contains public evidence about sampled software.
// A matching installed package is a review lead, never an automatic deny rule.
package privacycatalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

//go:embed assets/privacy-rules.v2.json
var data []byte

const (
	ReportedTransfer = "reported-transfer"
	ReviewLead       = "review-lead"
)

type Localized struct {
	Zh string `json:"zh"`
	En string `json:"en"`
}

type Source struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type Rule struct {
	ID         string    `json:"id"`
	Package    string    `json:"package"`
	Category   string    `json:"category"`
	Confidence string    `json:"confidence"`
	Title      Localized `json:"title"`
	Reason     Localized `json:"reason"`
	Impact     Localized `json:"impact"`
	Scope      Localized `json:"scope"`
	Source     Source    `json:"source"`
}

type Catalog struct {
	Schema int    `json:"schema"`
	ID     string `json:"id"`
	Rules  []Rule `json:"rules"`
}

var identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,95}$`)
var packagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
var categories = []string{"carrier-registration", "system-update", "diagnostics", "preinstalled-sdk", "telemetry", "ads"}

// Require the precise field names and types consumed by both clients. In
// particular, a missing or null package is not an explicit research-only "".
func decodeFields(input []byte, fields map[string]any) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(input, &obj); err != nil || len(obj) != len(fields) {
		return errors.New("invalid privacy catalog object")
	}
	for name, dest := range fields {
		raw, ok := obj[name]
		if !ok || bytes.Equal(raw, []byte("null")) {
			return errors.New("missing privacy catalog field: " + name)
		}
		if err := json.Unmarshal(raw, dest); err != nil {
			return err
		}
	}
	return nil
}

func validText(text string, limit int) bool {
	if strings.TrimSpace(text) == "" || strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return false
	}
	length := 0
	for _, r := range text {
		length += utf16.RuneLen(r) // Android String.length counts UTF-16 code units.
	}
	return length <= limit
}

func (l *Localized) UnmarshalJSON(input []byte) error {
	if err := decodeFields(input, map[string]any{"zh": &l.Zh, "en": &l.En}); err != nil {
		return err
	}
	if !validText(l.Zh, 1024) || !validText(l.En, 1024) {
		return errors.New("invalid privacy evidence text")
	}
	return nil
}

func (s *Source) UnmarshalJSON(input []byte) error {
	if err := decodeFields(input, map[string]any{"name": &s.Name, "url": &s.URL}); err != nil {
		return err
	}
	u, err := url.Parse(s.URL)
	if err != nil || !validText(s.Name, 80) || !validText(s.URL, 512) || !strings.HasPrefix(s.URL, "https://") ||
		u.Hostname() == "" || u.User != nil || strings.ContainsAny(s.URL, " \\") {
		return errors.New("invalid privacy evidence source")
	}
	return nil
}

func (r *Rule) UnmarshalJSON(input []byte) error {
	if err := decodeFields(input, map[string]any{
		"id": &r.ID, "package": &r.Package, "category": &r.Category, "confidence": &r.Confidence,
		"title": &r.Title, "reason": &r.Reason, "impact": &r.Impact, "scope": &r.Scope, "source": &r.Source,
	}); err != nil {
		return err
	}
	if !identifier.MatchString(r.ID) || (r.Package != "" && (len(r.Package) > 255 || !packagePattern.MatchString(r.Package))) ||
		!slices.Contains(categories, r.Category) || (r.Confidence != ReportedTransfer && r.Confidence != ReviewLead) {
		return errors.New("invalid privacy evidence rule")
	}
	return nil
}

func Decode(input []byte) (Catalog, error) {
	var c Catalog
	if len(input) == 0 || len(input) > 128*1024 || !utf8.Valid(input) {
		return c, errors.New("invalid privacy catalog data")
	}
	if err := decodeFields(input, map[string]any{"schema": &c.Schema, "id": &c.ID, "rules": &c.Rules}); err != nil {
		return Catalog{}, err
	}
	if c.Schema != 2 || !identifier.MatchString(c.ID) || len(c.Rules) == 0 || len(c.Rules) > 256 {
		return Catalog{}, errors.New("invalid privacy catalog metadata")
	}
	ids := make(map[string]bool)
	type sample struct{ pkg, scope, source string }
	studies := make(map[sample]bool)
	for _, r := range c.Rules {
		s := sample{r.Package, r.Scope.Zh, r.Source.URL}
		if ids[r.ID] || studies[s] {
			return Catalog{}, errors.New("duplicate privacy evidence")
		}
		ids[r.ID], studies[s] = true, true
	}
	return c, nil
}

var builtin = func() Catalog {
	c, err := Decode(data)
	if err != nil {
		panic(err)
	}
	return c
}()

// Builtin returns an independent copy of the embedded research records.
func Builtin() Catalog {
	return Catalog{Schema: builtin.Schema, ID: builtin.ID, Rules: slices.Clone(builtin.Rules)}
}

func (c Catalog) Match(packageName string) []Rule {
	if packageName == "" {
		return nil
	}
	var matched []Rule
	for _, r := range c.Rules {
		if r.Package == packageName {
			matched = append(matched, r)
		}
	}
	return matched
}

func Match(packageName string) []Rule { return builtin.Match(packageName) }
