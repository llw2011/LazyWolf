package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"lazywolf/internal/paths"
)

// Kind identifies which JSONL stream a remaining record came from.
const (
	KindAudit      = "audit"
	KindConnection = "connection"
)

// Record is one complete, already-written log line. Historical rows are not
// re-validated against the current schema: unknown or malformed lines are
// skipped rather than failing the whole read. Credentials and file paths are
// never included.
type Record struct {
	Time            time.Time
	Kind            string
	Actor           Actor
	Action          Action
	Outcome         Outcome
	DeviceID        string
	ServiceID       string
	ClaimID         string
	TokenID         string
	Protocol        Protocol
	Reason          string
	PostCommitError bool
	BytesUp         uint64
	BytesDown       uint64
	DurationMillis  uint64
}

// ReadStats counts what was kept or skipped while reading remaining files.
type ReadStats struct {
	Skipped int
}

type envelope struct {
	Time  time.Time       `json:"time"`
	Event json.RawMessage `json:"event"`
}

// Read loads complete records from the audit directory, including rotated
// backups. It never creates, rotates, or truncates files, and it will return
// complete lines even when Open would refuse a truncated final record. Unsafe
// directories or files (ACL, owner, links, reparse points) are rejected
// without reading their contents.
func Read(dir string) ([]Record, ReadStats, error) {
	var stats ReadStats
	if err := inspectDir(dir); err != nil {
		return nil, stats, err
	}
	var records []Record
	for _, stream := range []struct {
		name string
		kind string
	}{{"audit.jsonl", KindAudit}, {"conn.jsonl", KindConnection}} {
		for i := Backups; i >= 0; i-- {
			name := stream.name
			if i != 0 {
				name += fmt.Sprintf(".%d", i)
			}
			path := filepath.Join(dir, name)
			part, skipped, err := readLogFile(path, stream.kind)
			if err != nil {
				return nil, stats, err
			}
			stats.Skipped += skipped
			records = append(records, part...)
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].Time.Equal(records[j].Time) {
			return i < j
		}
		return records[i].Time.Before(records[j].Time)
	})
	return records, stats, nil
}

func inspectDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("audit directory: %w", err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe audit directory")
	}
	if err := rejectReparse(dir); err != nil {
		return err
	}
	if err := rejectUntrustedOwner(dir); err != nil {
		return err
	}
	ok, detail, err := paths.CheckRestricted(dir)
	if err != nil {
		return fmt.Errorf("check audit directory ACL: %w", err)
	}
	if !ok {
		if detail == "" {
			return errors.New("audit directory ACL is not restricted")
		}
		return fmt.Errorf("audit directory ACL is not restricted: %s", detail)
	}
	return nil
}

func readLogFile(path, kind string) ([]Record, int, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("inspect audit file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, errors.New("audit file is not regular")
	}
	if err := rejectReparse(path); err != nil {
		return nil, 0, err
	}
	if err := rejectUntrustedOwner(path); err != nil {
		return nil, 0, err
	}
	if err := rejectHardlinks(path); err != nil {
		return nil, 0, err
	}
	ok, _, err := paths.CheckRestricted(path)
	if err != nil {
		return nil, 0, fmt.Errorf("check audit file ACL: %w", err)
	}
	if !ok {
		return nil, 0, errors.New("audit file ACL is not restricted")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open audit file: %w", err)
	}
	defer f.Close()
	return parseLog(f, kind)
}

func parseLog(r io.Reader, kind string) ([]Record, int, error) {
	br := bufio.NewReader(r)
	var records []Record
	skipped := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			line = bytes.TrimSuffix(line, []byte{'\n'})
			line = bytes.TrimSuffix(line, []byte{'\r'})
			if rec, ok := parseRecord(line, kind); ok {
				records = append(records, rec)
			} else if len(bytes.TrimSpace(line)) > 0 {
				skipped++
			}
		}
		if err == io.EOF {
			return records, skipped, nil
		}
		if err != nil {
			return nil, skipped, fmt.Errorf("read audit file: %w", err)
		}
	}
}

func parseRecord(line []byte, kind string) (Record, bool) {
	var env envelope
	if err := json.Unmarshal(line, &env); err != nil || env.Time.IsZero() || len(env.Event) == 0 {
		return Record{}, false
	}
	rec := Record{Time: env.Time.UTC(), Kind: kind}
	switch kind {
	case KindConnection:
		var ev ConnectionEvent
		if err := json.Unmarshal(env.Event, &ev); err != nil || ev.DeviceID == "" {
			return Record{}, false
		}
		rec.DeviceID = ev.DeviceID
		rec.ServiceID = ev.ServiceID
		rec.Protocol = ev.Protocol
		rec.Reason = string(ev.Reason)
		rec.BytesUp = ev.BytesUp
		rec.BytesDown = ev.BytesDown
		rec.DurationMillis = ev.DurationMillis
		return rec, true
	default:
		var ev AuditEvent
		if err := json.Unmarshal(env.Event, &ev); err != nil || ev.Action == "" {
			return Record{}, false
		}
		rec.Actor = ev.Actor
		rec.Action = ev.Action
		rec.Outcome = ev.Outcome
		rec.DeviceID = ev.DeviceID
		rec.ServiceID = ev.ServiceID
		rec.ClaimID = ev.ClaimID
		rec.TokenID = ev.TokenID
		rec.Protocol = ev.Protocol
		rec.Reason = string(ev.Reason)
		rec.PostCommitError = ev.PostCommitError
		return rec, true
	}
}
