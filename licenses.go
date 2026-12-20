// Package lazywolf supplies the same offline licenses to every Go binary.
package lazywolf

import (
	_ "embed"
	"io"
)

//go:embed LICENSE
var License string

//go:embed THIRD-PARTY-NOTICES.txt
var ThirdPartyNotices string

// WriteLicenses works without a profile, credentials or a running service.
func WriteLicenses(out io.Writer) error {
	for _, text := range []string{License, "\n", ThirdPartyNotices} {
		if _, err := io.WriteString(out, text); err != nil {
			return err
		}
	}
	return nil
}
