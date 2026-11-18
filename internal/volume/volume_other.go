//go:build !linux

package volume

// Volume is the Linux volume handle; elsewhere Open fails.
type Volume struct{}

// Open reports that opening a volume needs Linux.
func Open(procRoot string, pid int, mountPath string) (*Volume, error) { return nil, ErrUnsupported }

func (v *Volume) Path() string                { return "" }
func (v *Volume) Close() error                { return nil }
func (v *Volume) Revision() (string, error)   { return "", ErrUnsupported }
func (v *Volume) Key(key string) (Key, error) { return Key{}, ErrUnsupported }
