package main

type syncEngine interface {
	Sync() error
	Close() error
}

// syncAfterStoreChange applies the new authorization snapshot synchronously.
// If an uncertain state cannot be synced, close the tunnel instead of leaving
// peer cleanup in an unknown state. A normal sync failure retains old behavior.
func syncAfterStoreChange(eng syncEngine, stateUncertain func() bool, logf func(string, ...any)) {
	if err := eng.Sync(); err != nil {
		logf("%v", err)
		if stateUncertain() {
			logf("WARN uncertain state and failed engine sync; stopping the tunnel")
			if closeErr := eng.Close(); closeErr != nil {
				logf("engine close: %v", closeErr)
			}
		}
	}
}
