package devicecatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"lazywolf/internal/keys"
)

const (
	SharePath             = "/api/device/shares"
	ShareWatchHeaderValue = "shares-v1"
	maxShareReply         = 2 << 20
)

var (
	ErrShareConflict = errors.New("sharing request or device changed")
	ErrShareInvalid  = errors.New("invalid sharing request")
)

type ShareChange struct {
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Root     string `json:"root,omitempty"`
	Port     int    `json:"port,omitempty"`
	CancelID string `json:"cancel_id,omitempty"`
	StopID   string `json:"stop_id,omitempty"`
}

type ShareItem struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	Root       string    `json:"root,omitempty"`
	Port       int       `json:"port,omitempty"`
	Status     string    `json:"status"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	Recipients int       `json:"recipients"`
}

type ShareState struct {
	DeviceName       string      `json:"device_name"`
	Purpose          string      `json:"purpose"`
	CanOffice        bool        `json:"can_office"`
	Online           bool        `json:"online"`
	PurposePending   bool        `json:"purpose_pending"`
	PurposeExpiresAt time.Time   `json:"purpose_expires_at,omitzero"`
	CanShare         bool        `json:"can_share"`
	Items            []ShareItem `json:"items"`
}

func ShareKind(port int) string {
	switch port {
	case 80, 443, 8080, 8443:
		return "web"
	case 22:
		return "ssh"
	case 3389:
		return "rdp"
	case 5900, 5985, 5986:
		return "tcp"
	}
	return ""
}

func (c ShareChange) Valid() bool {
	if c.CancelID != "" || c.StopID != "" {
		return c.Name == "" && c.Kind == "" && c.Root == "" && c.Port == 0 &&
			((c.StopID == "" && validID(c.CancelID, "shr_")) || (c.CancelID == "" && validID(c.StopID, "svc_")))
	}
	if !validShareName(c.Name) {
		return false
	}
	if c.Kind == "folder" {
		return c.Port == 0 && c.Root != "" && strings.TrimSpace(c.Root) == c.Root && len(c.Root) <= 4096 && utf8.ValidString(c.Root) && !strings.ContainsFunc(c.Root, unicode.IsControl)
	}
	return c.Root == "" && c.Kind != "" && c.Kind == ShareKind(c.Port)
}

func validShareName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 64 && !strings.ContainsFunc(name, unicode.IsControl)
}

func decodeShares(b []byte) (ShareState, error) {
	var s ShareState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > maxShareReply || dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF || !validShareName(s.DeviceName) || !validPurpose(s.Purpose) ||
		s.CanShare != (s.CanOffice && s.Online && s.Purpose == PurposeOffice && !s.PurposePending) || s.PurposePending == s.PurposeExpiresAt.IsZero() || s.Items == nil || len(s.Items) > MaxServices+32 {
		return ShareState{}, ErrReply
	}
	seen := map[string]bool{}
	for _, a := range s.Items {
		spec := ShareChange{Name: a.Name, Kind: a.Kind, Root: a.Root, Port: a.Port}
		if !spec.Valid() || seen[a.ID] || a.Recipients < 0 {
			return ShareState{}, ErrReply
		}
		seen[a.ID] = true
		switch a.Status {
		case "active":
			if !validID(a.ID, "svc_") {
				return ShareState{}, ErrReply
			}
		case "pending", "expired", "rejected", "cancelled":
			if !validID(a.ID, "shr_") || a.ExpiresAt.IsZero() {
				return ShareState{}, ErrReply
			}
		case "stopped":
			if !validID(a.ID, "svc_") {
				return ShareState{}, ErrReply
			}
		default:
			return ShareState{}, ErrReply
		}
	}
	return s, nil
}

// Separate from catalog reads and from purpose changes. Nothing in this
// credential authorizes changing the recipient list or approving a request.
func DeriveShareToken(psk keys.PresharedKey, server keys.PublicKey, id string) ([32]byte, error) {
	defer psk.Zero()
	return deriveBearer(psk, server, id, "lazywolf/device-shares/v1\x00")
}

type ShareSource struct{ source Source }

func (s *ShareSource) Clear() { s.source.Clear() }

func NewShareSource(origin, prefix, id, spki string, server keys.PublicKey, psk keys.PresharedKey) (ShareSource, error) {
	defer psk.Zero()
	s, err := newDeviceSource(origin, prefix, id, spki, server, psk, DeriveShareToken)
	defer s.Clear()
	return ShareSource{source: s}, err
}

func FetchShares(ctx context.Context, src ShareSource) (ShareState, error) {
	defer src.Clear()
	return requestDeviceState(ctx, &src.source, http.MethodGet, nil, SharePath, ShareWatchHeaderValue, maxShareReply, decodeShares)
}

func ChangeShares(ctx context.Context, src ShareSource, change ShareChange) (ShareState, error) {
	defer src.Clear()
	if !change.Valid() {
		return ShareState{}, ErrShareInvalid
	}
	b, err := json.Marshal(change)
	if err != nil {
		return ShareState{}, ErrShareInvalid
	}
	return requestDeviceState(ctx, &src.source, http.MethodPost, b, SharePath, ShareWatchHeaderValue, maxShareReply, decodeShares)
}

func WatchShares(ctx context.Context, src ShareSource, apply func(ShareState)) error {
	defer src.Clear()
	return watchReview(ctx, &src.source, SharePath, ShareWatchHeaderValue, maxShareReply, decodeShares, apply)
}
