//go:build !linux

package observer

// New reports that Layer 1 needs Linux.
func New() (Observer, error) { return nil, ErrUnsupported }
