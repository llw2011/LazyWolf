package console

import "sync"

// devicePresence tracks authenticated, long-lived device event streams
// (catalog, purpose and window subscriptions). A device is online exactly
// while at least one of its streams is open: opening the socket is the
// online event and closing it is the offline event. No handshake-age window
// or timer takes part in this decision, so a phone that disconnects is
// reported offline as soon as its stream closes.
type devicePresence struct {
	mu      sync.Mutex
	streams map[string]int
}

func newDevicePresence() *devicePresence {
	return &devicePresence{streams: map[string]int{}}
}

// open registers one stream for deviceID and reports whether the device
// changed from offline to online.
func (p *devicePresence) open(deviceID string) bool {
	if p == nil || deviceID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streams[deviceID]++
	return p.streams[deviceID] == 1
}

// close removes one stream for deviceID and reports whether the device
// changed from online to offline.
func (p *devicePresence) close(deviceID string) bool {
	if p == nil || deviceID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.streams[deviceID]
	if n <= 0 {
		return false
	}
	if n == 1 {
		delete(p.streams, deviceID)
		return true
	}
	p.streams[deviceID] = n - 1
	return false
}

// online reports whether the device currently holds an authenticated stream.
func (p *devicePresence) online(deviceID string) bool {
	if p == nil || deviceID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.streams[deviceID] > 0
}

// streamOpened marks the start of a device stream and publishes the online
// transition to both the administrator console and device catalog streams.
func (s *Server) streamOpened(deviceID string) {
	if s.presence.open(deviceID) {
		s.notifyPresence()
	}
}

// streamClosed marks the end of a device stream and publishes the offline
// transition.
func (s *Server) streamClosed(deviceID string) {
	if s.presence.close(deviceID) {
		s.notifyPresence()
	}
}

func (s *Server) notifyPresence() {
	s.live.Notify(statusKindPresence)
	s.catalogLive.Notify(statusKindPresence)
}
