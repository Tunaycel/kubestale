//go:build !linux

package procfs

import "errors"

// Dev is Linux-only.
func (OS) Dev(name string) (string, error) {
	return "", errors.ErrUnsupported
}
