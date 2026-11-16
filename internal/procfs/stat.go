package procfs

import (
	"bytes"
	"fmt"
	"strconv"
)

// StartTime returns field 22 of /proc/<pid>/stat: when the process started,
// in clock ticks after boot. A PID and its start time together name one
// process; a container restart reuses neither the pair nor, usually, the PID.
func StartTime(stat []byte) (uint64, error) {
	// comm (field 2) may contain spaces and parentheses; it ends at the last ')'.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, fmt.Errorf("stat: no comm field")
	}
	f := bytes.Fields(stat[i+1:]) // f[0] is field 3 (state)
	const idx = 22 - 3
	if len(f) <= idx {
		return 0, fmt.Errorf("stat: %d fields after comm, want more than %d", len(f), idx)
	}
	return strconv.ParseUint(string(f[idx]), 10, 64)
}
