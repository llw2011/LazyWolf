// Package privacycatalog contains review leads, never automatic deny rules.
package privacycatalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

//go:embed assets/privacy-rules.v1.json
var data []byte

type Localized struct {
	Zh string `json:"zh"`
	En string `json:"en"`
}
type Source struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Commit string `json:"commit"`
}
type Rule struct {
	ID         string    `json:"id"`
	Package    string    `json:"package"`
	Category   string    `json:"category"`
	Confidence string    `json:"confidence"`
	Title      Localized `json:"title"`
	Reason     Localized `json:"reason"`
	Impact     Localized `json:"impact"`
}
type Catalog struct {
	Schema int    `json:"schema"`
	ID     string `json:"id"`
	Source Source `json:"source"`
	Rules  []Rule `json:"rules"`
}

var packagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

func Decode(input []byte) (Catalog, error) {
	var c Catalog
	if len(input) == 0 || len(input) > 256*1024 {
		return c, errors.New("invalid privacy catalog size")
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Catalog{}, errors.New("invalid privacy catalog")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Catalog{}, errors.New("trailing privacy catalog data")
	}
	if c.Schema != 1 || c.ID == "" || c.Source.Name == "" || c.Source.URL == "" || !commitPattern.MatchString(c.Source.Commit) || len(c.Rules) > 256 {
		return Catalog{}, errors.New("invalid privacy catalog metadata")
	}
	ids := map[string]bool{}
	packages := map[string]bool{}
	for _, r := range c.Rules {
		if r.ID == "" || ids[r.ID] || packages[r.Package] || !packagePattern.MatchString(r.Package) || r.Confidence != "package-name-only" || (r.Category != "telemetry" && r.Category != "ads") {
			return Catalog{}, errors.New("invalid privacy review rule")
		}
		for _, t := range []Localized{r.Title, r.Reason, r.Impact} {
			if t.Zh == "" || t.En == "" || len(t.Zh) > 2048 || len(t.En) > 2048 {
				return Catalog{}, errors.New("invalid privacy rule explanation")
			}
		}
		ids[r.ID] = true
		packages[r.Package] = true
	}
	return c, nil
}

// Builtin returns a fresh copy; edits never change subsequent matches.
func Builtin() Catalog {
	c, err := Decode(data)
	if err != nil {
		panic(err)
	}
	return c
}
func All() []Rule        { return Builtin().Rules }
func SourceInfo() Source { return Builtin().Source }
func Match(packageName string) []Rule {
	for _, r := range All() {
		if r.Package == packageName {
			return []Rule{r}
		}
	}
	return nil
}
