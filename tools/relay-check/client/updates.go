package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"lazywolf/internal/ota"
)

func matchesRelease(m ota.Manifest, digest string) bool {
	return !m.Rollback && len(digest) == 64 && strings.EqualFold(m.SHA256, digest)
}

func (c *check) updateStep(parent context.Context, command string) error {
	p := &c.profile
	src, err := ota.NewSource("https://"+c.addr, p.APIPrefix, p.DeviceID, c.pin.String(), p.ServerPublicKey, p.PresharedKey)
	if err != nil {
		return errors.New("update-source")
	}
	defer src.Clear()
	// Let the production client enforce its own request and transfer
	// deadlines. Slow uplinks must not trip a shorter lab-only timeout.
	ctx := parent
	platform, absent := strings.CutPrefix(command, "NO")
	var releases []string
	switch platform {
	case "WINDOWS":
		releases = []string{ota.Windows}
	case "ANDROID":
		releases = []string{ota.Android}
	case "UPDATE":
		releases = []string{ota.Windows, ota.Android}
	default:
		return errors.New("command")
	}
	for _, product := range releases {
		if !absent && c.hashes[product] == "" {
			return errors.New("update-missing-sha256")
		}
		offer, err := ota.Check(ctx, src, product)
		if absent {
			// A transport failure or revoked device is not an empty release.
			if !errors.Is(err, ota.ErrNoUpdate) {
				return errors.New("expected-unpublished-" + product)
			}
			fmt.Printf("PASS %s product=%s status=204\n", command, product)
			continue
		}
		if err != nil {
			return errors.New("update-check")
		}
		want := offer.Manifest
		if !matchesRelease(want, c.hashes[product]) {
			return errors.New("update-unexpected-release")
		}
		events, err := verifyDownload(ctx, src, offer)
		if err != nil {
			return err
		}
		fmt.Printf("PASS %s version=%s code=%d bytes=%d progress=%d signature=true sha256=true removed=true\n",
			command, want.Version, want.Code, want.Size, events)
	}
	return nil
}

func verifyDownload(ctx context.Context, src ota.Source, offer ota.Signed) (events int, err error) {
	defer src.Clear()
	dir, err := os.MkdirTemp("", "lazywolf-relay-check-")
	if err != nil {
		return 0, errors.New("update-staging")
	}
	defer func() {
		if os.Remove(dir) != nil {
			err = errors.New("update-cleanup")
		}
	}()
	last := int64(-1)
	valid := true
	path, err := ota.Download(ctx, src, offer, dir, func(n, total int64) {
		if total != offer.Manifest.Size || n <= last || n > total || events == 0 && n != 0 {
			valid = false
		}
		last = n
		events++
	})
	if err != nil {
		return 0, errors.New("update-download")
	}
	defer func() {
		if os.Remove(path) != nil {
			err = errors.New("update-cleanup")
		}
	}()
	if !valid || events < 3 || last != offer.Manifest.Size {
		return 0, errors.New("update-progress")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, errors.New("update-open")
	}
	defer f.Close()
	if ota.VerifyFile(f, offer, offer.Manifest.Product) != nil {
		return 0, errors.New("update-signature-or-digest")
	}
	return events, nil
}
