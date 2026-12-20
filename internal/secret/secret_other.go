//go:build !windows

package secret

const (
	scheme        = "unsupported on this platform (no encryption at rest implemented)"
	schemeMachine = scheme
	supported     = false
)

func protect([]byte, string, bool) ([]byte, error) { return nil, ErrUnsupported }
func unprotect([]byte, string) ([]byte, error)     { return nil, ErrUnsupported }
