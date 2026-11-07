//go:build !windows

package client

// startNetNotify is a no-op off Windows: no network-change hook, so only
// handshake failures (backoff) move the endpoint.
func startNetNotify(onChange func()) (stop func(), err error) {
	return func() {}, nil
}

func netNotifyHandlers() int { return 0 }
