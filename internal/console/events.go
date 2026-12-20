package console

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazywolf/internal/audit"
	"lazywolf/internal/store"
)

const (
	eventTypeDeviceOnline  = "device_online"
	eventTypeInviteClaimed = "invite_claimed"
	eventTypeGrantAdd      = "grant_add"
	eventTypeGrantRemove   = "grant_remove"

	eventLimitDefault = 200
	eventLimitMax     = 500
	tokenAuditLimit   = 100

	// eventCursorReplay marks an initial history replay that still needs
	// the current online-device snapshot on the last page. Clients just
	// pass the returned cursor back as since.
	eventCursorReplay = "|snap"
)

type agentEvent struct {
	Type          string     `json:"type"`
	Time          time.Time  `json:"time"`
	DeviceID      string     `json:"device_id,omitempty"`
	DeviceName    string     `json:"device_name,omitempty"`
	ServiceID     string     `json:"service_id,omitempty"`
	ServiceName   string     `json:"service_name,omitempty"`
	ClaimID       string     `json:"claim_id,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Online        *bool      `json:"online,omitempty"`
}

type agentEventsResponse struct {
	Events  []agentEvent `json:"events"`
	Cursor  string       `json:"cursor"`
	HasMore bool         `json:"has_more"`
}

type tokenAuditResponse struct {
	Available bool              `json:"available"`
	Records   []auditRecordView `json:"records"`
}

func parseEventSince(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// parseEventCursor reads since and whether this request is still an initial
// history replay (omitted since, or a cursor ending in eventCursorReplay).
func parseEventCursor(raw string) (since time.Time, replay bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, true, nil
	}
	if strings.HasSuffix(raw, eventCursorReplay) {
		replay = true
		raw = strings.TrimSuffix(raw, eventCursorReplay)
	}
	since, err = parseEventSince(raw)
	return since, replay, err
}

func parseEventLimit(raw string) int {
	if strings.TrimSpace(raw) == "" {
		return eventLimitDefault
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return eventLimitDefault
	}
	if n > eventLimitMax {
		return eventLimitMax
	}
	return n
}

func eventCursor(t time.Time, replay bool) string {
	s := t.UTC().Format(time.RFC3339Nano)
	if replay {
		return s + eventCursorReplay
	}
	return s
}

func afterSince(t, since time.Time) bool {
	if since.IsZero() {
		return true
	}
	return t.UTC().After(since)
}

func agentCanSeePresence(tok store.AgentToken, ok bool) bool {
	if !ok {
		return true
	}
	return tok.HasScope(store.ScopeRead) || tok.HasScope(store.ScopeControl)
}

func agentCanSeeGrants(tok store.AgentToken, ok bool) bool {
	if !ok {
		return true
	}
	return tok.AppAccess != store.AppAccessNone && (tok.HasScope(store.ScopeRead) || tok.HasScope(store.ScopeControl))
}

func agentCanSeeInvites(tok store.AgentToken, ok bool) bool {
	if !ok {
		return true
	}
	return tok.HasScope(store.ScopeInvite) || tok.HasScope(store.ScopeRead) || tok.HasScope(store.ScopeControl)
}

func boolPtr(v bool) *bool { return &v }

func (s *Server) listAgentEvents(w http.ResponseWriter, r *http.Request) {
	since, replay, err := parseEventCursor(r.URL.Query().Get("since"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", "since is not a valid time")
		return
	}
	limit := parseEventLimit(r.URL.Query().Get("limit"))
	now := s.cfg.Now().UTC()
	tok, hasTok := agentTokenFrom(r)

	var events []agentEvent
	// Handshake-after-since catch-up belongs in the chronological stream.
	// The current online snapshot is appended only after a history replay
	// reaches its last page (see replay / eventCursorReplay).
	if !replay && agentCanSeePresence(tok, hasTok) {
		events = append(events, s.deviceOnlineEvents(since, tok, hasTok)...)
	}
	if (agentCanSeeGrants(tok, hasTok) || agentCanSeeInvites(tok, hasTok)) && s.cfg.AuditLog != nil {
		snap, err, ok := s.loadAuditLog()
		if !ok {
			// Listing is unavailable; still return presence and a cursor.
		} else if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "unavailable", "temporarily unable to read the remaining records")
			return
		} else {
			events = append(events, s.auditDerivedEvents(snap, since, tok, hasTok)...)
		}
	}

	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Time.Equal(events[j].Time) {
			if events[i].Type != events[j].Type {
				return events[i].Type < events[j].Type
			}
			if events[i].DeviceID != events[j].DeviceID {
				return events[i].DeviceID < events[j].DeviceID
			}
			return events[i].ServiceID < events[j].ServiceID
		}
		return events[i].Time.Before(events[j].Time)
	})

	out := agentEventsResponse{Events: []agentEvent{}, Cursor: eventCursor(now, false)}
	n := len(events)
	if n > limit {
		cut := events[limit-1].Time
		n = limit
		for n < len(events) && events[n].Time.Equal(cut) {
			n++
		}
	}
	if n > 0 {
		out.Events = events[:n]
	}
	out.HasMore = n < len(events)
	if out.HasMore {
		out.Cursor = eventCursor(out.Events[len(out.Events)-1].Time, replay)
	} else if replay && agentCanSeePresence(tok, hasTok) {
		snapshot := s.deviceOnlineEvents(time.Time{}, tok, hasTok)
		// Dedup devices already present on this last history page.
		seen := make(map[string]struct{})
		for _, ev := range out.Events {
			if ev.Type == eventTypeDeviceOnline {
				seen[ev.DeviceID] = struct{}{}
			}
		}
		for _, ev := range snapshot {
			if _, ok := seen[ev.DeviceID]; ok {
				continue
			}
			out.Events = append(out.Events, ev)
		}
		out.Cursor = eventCursor(now, false)
	}
	if s.agentPermissionsCurrent(w, r) {
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) deviceOnlineEvents(since time.Time, tok store.AgentToken, hasTok bool) []agentEvent {
	devs := s.st.Devices()
	engineRunning := runtimeRunning(s.cfg.Runtime)
	var peers map[string]PeerStatus
	if engineRunning && s.cfg.Runtime != nil {
		for _, d := range devs {
			if d.Status == store.StatusActive {
				st := s.cfg.Runtime.Status()
				peers = make(map[string]PeerStatus, len(st.Peers))
				for _, p := range st.Peers {
					peers[p.DeviceID] = p
				}
				break
			}
		}
	}
	var out []agentEvent
	for _, d := range devs {
		if hasTok && !tok.AllowsDevice(d.ID) {
			continue
		}
		inconsistent := s.st.Inconsistent(d.ID)
		var hs *time.Time
		if p, ok := peers[d.ID]; ok && d.Status == store.StatusActive {
			hs = p.LastHandshake
		}
		if !deviceOnline(d.Status, inconsistent, engineRunning, s.presence.online(d.ID)) || hs == nil {
			continue
		}
		at := hs.UTC()
		// A first poll with no since returns currently-online devices as a
		// snapshot. Later polls only include observations after the cursor.
		if !since.IsZero() && !afterSince(at, since) {
			continue
		}
		out = append(out, agentEvent{
			Type:          eventTypeDeviceOnline,
			Time:          at,
			DeviceID:      d.ID,
			DeviceName:    d.Name,
			LastHandshake: ptrTime(at),
			Online:        boolPtr(true),
		})
	}
	return out
}

func (s *Server) auditDerivedEvents(snap AuditLogSnapshot, since time.Time, tok store.AgentToken, hasTok bool) []agentEvent {
	var out []agentEvent
	seeGrants := agentCanSeeGrants(tok, hasTok)
	seeInvites := agentCanSeeInvites(tok, hasTok)
	for _, rec := range snap.Records {
		if rec.Kind == "connection" || rec.Outcome != string(audit.OutcomeSuccess) || !afterSince(rec.Time, since) {
			continue
		}
		switch rec.Action {
		case string(audit.ActionGrantAdd), string(audit.ActionGrantRemove):
			if !seeGrants || rec.DeviceID == "" || rec.ServiceID == "" {
				continue
			}
			if hasTok && (!tok.AllowsDevice(rec.DeviceID) || !tok.AllowsService(rec.ServiceID) || !s.agentGrantTarget(tok, rec.ServiceID)) {
				continue
			}
			typ := eventTypeGrantAdd
			if rec.Action == string(audit.ActionGrantRemove) {
				typ = eventTypeGrantRemove
			}
			out = append(out, agentEvent{
				Type:        typ,
				Time:        rec.Time.UTC(),
				DeviceID:    rec.DeviceID,
				DeviceName:  s.auditName(rec.DeviceID, "dev_"),
				ServiceID:   rec.ServiceID,
				ServiceName: s.auditName(rec.ServiceID, "svc_"),
			})
		case string(audit.ActionClaimDeliver):
			if !seeInvites || rec.DeviceID == "" {
				continue
			}
			if hasTok && !tok.AllowsDevice(rec.DeviceID) {
				continue
			}
			out = append(out, agentEvent{
				Type:       eventTypeInviteClaimed,
				Time:       rec.Time.UTC(),
				DeviceID:   rec.DeviceID,
				DeviceName: s.auditName(rec.DeviceID, "dev_"),
				ClaimID:    rec.ClaimID,
			})
		}
	}
	return out
}

func (s *Server) listTokenAuditRecords(w http.ResponseWriter, r *http.Request) {
	id := auditID(r.PathValue("id"), "atk_")
	if id == "" {
		writeErr(w, http.StatusNotFound, "not_found", "token not found")
		return
	}
	var found bool
	for _, tok := range s.st.AgentTokens() {
		if tok.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "token not found")
		return
	}
	snap, err, ok := s.loadAuditLog()
	if !ok {
		writeJSON(w, http.StatusOK, tokenAuditResponse{Records: []auditRecordView{}})
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "temporarily unable to read the remaining records")
		return
	}
	matched := make([]AuditLogRecord, 0)
	for _, rec := range snap.Records {
		if rec.Kind != "connection" && rec.TokenID == id {
			matched = append(matched, rec)
		}
	}
	start := 0
	if len(matched) > tokenAuditLimit {
		start = len(matched) - tokenAuditLimit
	}
	recent := matched[start:]
	out := tokenAuditResponse{Available: true, Records: make([]auditRecordView, 0, len(recent))}
	for i := len(recent) - 1; i >= 0; i-- {
		out.Records = append(out.Records, s.presentAuditRecord(recent[i]))
	}
	writeJSON(w, http.StatusOK, out)
}
