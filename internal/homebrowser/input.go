package homebrowser

import "lazywolf/internal/devicecatalog"

// Share only the wire types with the mobile client. Rendering and the
// admission policy stay on the host.
type Viewport = devicecatalog.WindowSize
type Input = devicecatalog.WindowInput

var ErrInvalidInput = devicecatalog.ErrInvalidWindowInput

func DecodeInput(data []byte, v Viewport) (Input, error) {
	return devicecatalog.DecodeWindowInput(data, v)
}
