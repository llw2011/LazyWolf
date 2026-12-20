//go:build meshlab && android

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"time"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/devicecatalog"
	"lazywolf/internal/tlspin"
	"lazywolf/mobile/lwmobile"
)

type purposeEvent struct{ snapshot, code string }
type purposeUpdates chan purposeEvent

func (u purposeUpdates) OnCatalog(snapshot, code string) {
	if code != "" {
		snapshot = ""
	}
	select {
	case u <- purposeEvent{snapshot, code}:
	default:
	}
}

func catalogMatches(raw, purpose, app string) bool {
	var c devicecatalog.Reply
	if json.Unmarshal([]byte(raw), &c) != nil || c.Format != devicecatalog.Format || c.Purpose != purpose {
		return false
	}
	if app == "" {
		return len(c.Services) == 0
	}
	return len(c.Services) == 1 && c.Services[0].Name == app
}

func (u purposeUpdates) next(purpose, app string) bool {
	select {
	case event := <-u:
		return event.code == "" && catalogMatches(event.snapshot, purpose, app)
	case <-time.After(10 * time.Second):
		return false
	}
}

// Exercise the actual mobile binding without a VPN fd, app directory,
// Android settings, persistent credentials or the enrolled phone profile.
func runPurpose(o *options) error {
	c, err := net.DialTimeout("tcp4", o.usb.String(), 4*time.Second)
	if err != nil {
		return errUSB
	}
	defer c.Close()
	control := purposeControl{c, o}
	var pin tlspin.Pin
	if control.send("hello", nil) != nil || control.expect("console", pin[:]) != nil || pin.IsZero() {
		return errUSB
	}
	invite, err := claimuri.Build("https://"+o.usb.String()+claimuri.ClaimPath+o.purposeToken(pin.String()), pin.String())
	if err != nil {
		return errors.New("invalid isolated invitation")
	}
	var priv, psk, relay [32]byte
	defer clear(psk[:])
	_, _ = rand.Read(priv[:])
	profile, err := lwmobile.Claim(invite, "", "purpose", priv[:], psk[:], relay[:])
	clear(priv[:])
	clear(relay[:])
	if err != nil {
		return errors.New("isolated TLS claim failed")
	}
	note("claimed temporary home invitation over pinned HTTPS")
	// All mobile catalog calls wipe their PSK argument, including failures.
	key := func() []byte { return bytes.Clone(psk[:]) }
	checkHome := func() bool {
		body, e := lwmobile.FetchServices(profile, key())
		return e == nil && catalogMatches(body, devicecatalog.PurposeHome, purposeHomeApp)
	}
	read := func(target string) devicecatalog.PurposeState {
		raw, e := lwmobile.ConnectionPurpose(profile, key(), target, "")
		var state devicecatalog.PurposeState
		if e != nil || json.Unmarshal([]byte(raw), &state) != nil || !state.Valid() {
			return devicecatalog.PurposeState{}
		}
		return state
	}
	submit := func() string {
		state := read(devicecatalog.PurposeOffice)
		if state.Purpose != devicecatalog.PurposeHome || state.Request == nil || state.Request.Target != devicecatalog.PurposeOffice || !checkHome() {
			return ""
		}
		return state.Request.ID
	}
	subscribe := func(purpose, app string) (*lwmobile.ServiceFeed, purposeUpdates) {
		f, e := lwmobile.OpenServiceFeed(profile, key())
		if e != nil {
			return nil, nil
		}
		events := make(purposeUpdates, 16)
		f.Start(events)
		if !catalogMatches(f.Initial(), purpose, app) || !events.next(purpose, app) {
			f.Close()
			return nil, nil
		}
		return f, events
	}
	state := read("")
	if state.Purpose != devicecatalog.PurposeHome || !state.CanOffice || state.Request != nil {
		return errors.New("unexpected initial purpose")
	}
	home, _ := subscribe(devicecatalog.PurposeHome, purposeHomeApp)
	if home == nil {
		return errors.New("home feed missing")
	}
	defer home.Close()
	first := submit()
	if first == "" {
		return errors.New("pending office request expanded access or failed")
	}
	note("pending request: home app only")
	if control.send("pending", nil) != nil || control.expect("rejected", nil) != nil {
		return errUSB
	}
	state = read("")
	if state.Result != "rejected" || state.Request != nil || state.Purpose != devicecatalog.PurposeHome || !checkHome() {
		return errors.New("rejection changed home access")
	}
	note("rejection visible; home app unchanged")
	second := submit()
	if second == "" || second == first {
		return errors.New("new request failed")
	}
	home.Close()
	if control.send("away", nil) != nil || control.expect("approved", nil) != nil {
		return errUSB
	}
	state = read("")
	if state.Result != "approved" || state.Request != nil || state.Purpose != devicecatalog.PurposeOffice {
		return errors.New("missing approval after reconnect")
	}
	office, events := subscribe(devicecatalog.PurposeOffice, o.purposeWorkApp())
	if office == nil {
		return errors.New("reconnected feed not office-only")
	}
	defer office.Close()
	note("reconnected with original lab profile: office app only")
	if control.send("rejoined", nil) != nil {
		return errUSB
	}
	if o.window {
		var list devicecatalog.Reply
		if json.Unmarshal([]byte(office.Initial()), &list) != nil || len(list.Services) != 1 || !list.Services[0].Browser {
			return errors.New("window capability missing from catalog")
		}
		if err := checkMobileWindow(control, profile, key(), list.Services[0].ID); err != nil {
			return err
		}
	}
	if !events.next(devicecatalog.PurposeOffice, "") {
		return errors.New("missing grant removal on live feed")
	}
	note("grant removal pushed; catalog empty")
	office.Close()
	if control.send("empty", nil) != nil || control.expect("revoked", nil) != nil {
		return errUSB
	}
	_, pe := lwmobile.ConnectionPurpose(profile, key(), "", "")
	_, ce := lwmobile.FetchServices(profile, key())
	if pe == nil || ce == nil || lwmobile.ErrorCode(pe.Error()) != lwmobile.CodeCatalogAuth || lwmobile.ErrorCode(ce.Error()) != lwmobile.CodeCatalogAuth {
		return errors.New("revoked credentials not rejected by both APIs")
	}
	note("revoked credentials rejected by purpose and service APIs")
	return control.send("denied", nil)
}
