//go:build windows

// Package clientsvc runs one Windows client independently of the user desktop.
// SCM owns process lifetime. The tray has no access to the service profile.
package clientsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"lazywolf/internal/client"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/version"
)

const (
	stateName  = "connection.json"
	logName    = "events.log"
	maxLogSize = 128 * 1024
	// Up to 256 launch rows, including windows with no corresponding listener.
	maxStateSize = 160 << 10
	// Earlier lists mixed granted applications and synthetic peer desktops.
	appListVersion = 1
)

type connection struct {
	PID         int
	Version     string
	Since       time.Time
	Phase       string
	Forwards    int
	AppsVersion int
	Launch      *launchList `json:",omitempty"`
}

type journal struct {
	mu         sync.Mutex
	stateDir   string
	current    connection // last successfully published state
	lastEvent  connection // event log deduplication is independent of state writes
	closed     bool
	lastStatus time.Time
	appSlot    int // -1 until readable, 0 for legacy only, otherwise 1 or 2
}

func newJournal(dir string) *journal {
	return &journal{
		stateDir: dir, appSlot: reservedSlot(dir),
		current: connection{PID: os.Getpid(), Version: version.Version, Since: time.Now().UTC(), AppsVersion: appListVersion},
	}
}

func (j *journal) publish(phase string, count int) {
	j.publishState(phase, count, nil, time.Time{})
}

func (j *journal) publishState(phase string, count int, rows launchList, updated time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !updated.IsZero() {
		if updated.Before(j.lastStatus) {
			return
		}
		j.lastStatus = updated
	}
	next := j.current
	next.Phase, next.Forwards = phase, count
	// Keep the old immutable list when only traffic counters changed.
	if phase != "connected" || len(rows) == 0 {
		next.Launch = nil
	} else if next.Launch == nil || !slices.Equal(*next.Launch, rows) {
		next.Launch = &rows
	}
	event := next
	event.Launch = nil // service list changes do not generate connection events
	if j.closed && event != j.lastEvent {
		return
	}
	if phase == "stopped" || phase == "failed" || phase == "unauthorized" {
		j.closed = true
	}
	// A transient replacement failure must not suppress the next matching
	// notification. After shutdown only the same terminal state may retry.
	if next != j.current {
		if j.writeStatus(next) == nil {
			j.current = next
		}
	}
	if event == j.lastEvent {
		return
	}
	j.lastEvent = event
	// Only fixed event names and a count, never connection settings or raw errors.
	file := filepath.Join(j.stateDir, logName)
	if st, err := os.Stat(file); err == nil && st.Size() >= maxLogSize {
		if os.Rename(file, file+".1") != nil {
			return
		}
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err == nil {
		fmt.Fprintf(f, "%s %s forwards=%d\n", time.Now().UTC().Format(time.RFC3339), phase, count)
		_ = f.Close()
	}
}

func (j *journal) finish(err error, stopped bool) {
	switch {
	case errors.Is(err, devicecatalog.ErrDeviceUnauthorized):
		j.publish("unauthorized", 0)
	case stopped:
		j.publish("stopped", 0)
	default:
		j.publish("failed", 0)
	}
}

func (j *journal) observe(s client.LiveStatus) {
	phase := "connecting"
	switch {
	case s.NoNetwork:
		phase = "offline"
	case s.Connected && !s.LastHandshake.IsZero():
		phase = "connected"
	case s.GaveUp || s.HandshakeRetries > 0 || s.EndpointError != "":
		phase = "retrying"
	}
	var rows launchList
	if phase == "connected" {
		rows = launchRows(s)
	}
	j.publishState(phase, len(s.Forwards), rows, s.Updated)
}

func describe(c connection) string {
	switch c.Phase {
	case "connected":
		return "已连接"
	case "offline":
		return "等待网络"
	case "retrying":
		return "正在重新连接"
	case "stopped":
		return "已断开"
	case "failed":
		return "连接失败"
	case "unauthorized":
		return "设备授权无效"
	default:
		return "正在连接"
	}
}

func readStatus(dir string) (connection, bool) {
	var disk statusFile
	data, err := readStatusFile(dir, stateName)
	if err != nil || json.Unmarshal(data, &disk) != nil {
		return connection{}, false
	}
	c := disk.connection
	if c.PID <= 0 || c.Since.IsZero() || c.Phase == "" || c.Forwards < 0 || c.Forwards > client.MaxForwards ||
		(c.Launch != nil && (c.Phase != "connected" || !c.Launch.validFor(c.Forwards))) {
		return connection{}, false
	}
	return disk.expand(dir)
}

// StatusText never treats a leftover file from a crashed service as live.
func StatusText() string {
	st, err := queryStatus()
	if err != nil {
		return "服务不可用"
	}
	var c connection
	if p, err := location(); err == nil {
		c, _ = readStatus(p.state)
	}
	return statusLabel(st, c)
}

func statusLabel(st svc.Status, c connection) string {
	switch st.State {
	case svc.Stopped:
		if c.Phase == "failed" || c.Phase == "unauthorized" {
			return describe(c)
		}
		return "已断开"
	case svc.StopPending:
		return "正在断开"
	case svc.Running:
		if st.ProcessId != 0 && c.PID == int(st.ProcessId) {
			return describe(c)
		}
	}
	return "正在连接"
}

func (p locations) validated() bool {
	c, ok := readStatus(p.state)
	return ok && c.Phase == "validated"
}

type host struct{ root locations }

func Serve() error {
	p, err := installedLocation()
	if err != nil {
		return err
	}
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return errors.New("service manager required")
	}
	return svc.Run(Name, &host{p})
}

func (h *host) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	dry := len(args) == 2 && args[1] == "validate"
	if len(args) > 1 && !dry {
		return true, 101
	}
	if !dry && !h.root.enabled() {
		return false, 0
	}
	j := newJournal(h.root.state)
	blob, err := h.root.readProfile()
	defer clear(blob)
	if err != nil || client.ValidateServiceProfile(blob) != nil {
		j.publish("failed", 0)
		if dry {
			return true, 102
		}
		return false, 0
	}
	if dry {
		j.publish("validated", 0)
		return false, 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	j.publish("connecting", 0)
	go func() {
		options := client.RunOptions{
			OnStatus:             j.observe,
			OnDeviceUnauthorized: func() { j.publish("unauthorized", 0) },
		}
		if bridge, err := newWindowBridge(h.root); err == nil {
			defer bridge.close()
			options.ManagedWindows = bridge.run
		}
		if checks, err := newLocalBridge(h.root, recheckPipe(uint32(os.Getpid()))); err == nil {
			defer checks.close()
			options.ManagedRecheck = checks.serveRechecks
		}
		done <- client.RunServiceProfile(ctx, blob, options)
	}()
	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- current
	for {
		select {
		case r, ok := <-requests:
			if !ok || r.Cmd == svc.Stop || r.Cmd == svc.Shutdown {
				changes <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				cancel()
				j.finish(<-done, true)
				return false, 0
			}
			if r.Cmd == svc.Interrogate {
				changes <- current
			}
		case err := <-done:
			j.finish(err, false)
			// Transient network failures are retried inside RunServiceProfile.
			// Reject invalid credentials and policy without an automatic restart loop.
			if err != nil {
				return false, 0
			}
			return true, 103
		}
	}
}
