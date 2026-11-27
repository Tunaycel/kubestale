// Package stale is Layer 0: it finds processes of a container that hold a
// deleted revision of a mounted Secret or ConfigMap file open. It needs no
// eBPF and works after the rotation has happened.
package stale

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"

	"github.com/Tunaycel/kubestale/internal/procfs"
	"github.com/Tunaycel/kubestale/internal/verdict"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// Options configures a scan. ProcRoot defaults to /proc; FS to the real
// filesystem.
type Options struct {
	ProcRoot string
	FS       procfs.FS
	// ReadFile reads /proc/<pid>/mountinfo; defaults to os.ReadFile.
	ReadFile func(string) ([]byte, error)
}

// Scan checks every process of target's container (see
// procfs.ContainerProcesses) for descriptors that point at a deleted file of
// the volume mounted at target.MountPath.
func Scan(target kubestale.Target, opt Options) kubestale.Report {
	if opt.ProcRoot == "" {
		opt.ProcRoot = "/proc"
	}
	if opt.FS == nil {
		opt.FS = procfs.OS{}
	}
	if opt.ReadFile == nil {
		opt.ReadFile = os.ReadFile
	}
	target.MountPath = path.Clean(target.MountPath)
	rep := kubestale.Report{Target: target}
	ev := &rep.Evidence
	fail := func(format string, a ...any) kubestale.Report {
		ev.Errors = append(ev.Errors, fmt.Sprintf(format, a...))
		rep.Verdict, rep.Reason = verdict.Decide(*ev)
		return rep
	}

	raw, err := opt.ReadFile(filepath.Join(opt.ProcRoot, strconv.Itoa(target.PID), "mountinfo"))
	if err != nil {
		return fail("read mountinfo of pid %d: %v", target.PID, err)
	}
	mounts, err := procfs.ParseMountinfo(bytes.NewReader(raw))
	if err != nil {
		return fail("parse mountinfo of pid %d: %v", target.PID, err)
	}
	m, ok := procfs.MountFor(mounts, target.MountPath)
	if !ok || m.MountPoint == "/" {
		return fail("%s is not a mount in pid %d's namespace", target.MountPath, target.PID)
	}
	ev.Device, ev.FSType = m.Device(), m.FSType
	ev.PinnedRevision, ev.PinnedRevisionDeleted, ev.SubPath = m.PinnedRevision()

	ns, err := procfs.MountNS(opt.FS, opt.ProcRoot, target.PID)
	if err != nil {
		return fail("mount namespace of pid %d: %v", target.PID, err)
	}
	pids, err := procfs.ContainerProcesses(opt.FS, opt.ProcRoot, target.PID, ns)
	if err != nil {
		if pids == nil {
			return fail("list processes: %v", err)
		}
		ev.Errors = append(ev.Errors, err.Error())
	}
	for _, pid := range pids {
		held, err := procfs.HeldDeleted(opt.FS, opt.ProcRoot, pid, m, mounts)
		ev.HeldOld = append(ev.HeldOld, held...)
		if err != nil {
			ev.Errors = append(ev.Errors, err.Error())
		}
		mapped, err := procfs.HeldMapped(opt.FS, opt.ProcRoot, pid, m, m.MountPoint)
		ev.HeldOld = append(ev.HeldOld, mapped...)
		if err != nil {
			ev.Errors = append(ev.Errors, err.Error())
		}
	}
	rep.Verdict, rep.Reason = verdict.Decide(*ev)
	return rep
}
