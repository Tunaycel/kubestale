package procfs

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Dev stats name, following links, and returns the file's device.
func (OS) Dev(name string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(name, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)), nil
}
