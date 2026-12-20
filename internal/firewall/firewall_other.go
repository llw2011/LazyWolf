//go:build !windows

package firewall

// Elevated is false off Windows.
func Elevated() bool { return false }

// Query is not supported off Windows.
func Query() (Status, error) { return Status{}, ErrUnsupported }

// Install is not supported off Windows.
func Install(Spec) ([]Rule, error) { return nil, ErrUnsupported }

// Uninstall is not supported off Windows.
func Uninstall() ([]string, error) { return nil, ErrUnsupported }
