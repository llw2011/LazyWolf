//go:build !windows

package client

func inboundTarget(port uint16) (uint16, func() bool) {
	return port, nil
}
