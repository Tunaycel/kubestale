// Package verdict is the only place verdicts are decided. Every path that
// lacks an observation ends in INCONCLUSIVE.
package verdict

import (
	"fmt"
	"strings"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// Decide returns the verdict and its reason for the given evidence. When the
// key also reaches the container as environment variables next to the volume
// that was checked, the reason says so: those never update, whatever the
// volume's verdict.
func Decide(e kubestale.Evidence) (kubestale.Verdict, string) {
	v, r := decide(e)
	// An env-only reason already names the variables, unless an immutable
	// object decided first.
	if len(e.EnvVars) > 0 && (!e.EnvOnly || e.Immutable) {
		r += "; the key also reaches the container as environment variable(s) " + strings.Join(e.EnvVars, ", ") +
			", which never update in a running container"
	}
	return v, r
}

func decide(e kubestale.Evidence) (kubestale.Verdict, string) {
	if e.SubPath {
		if e.PinnedRevisionDeleted {
			return kubestale.NotUpdatable, fmt.Sprintf("the file is a subPath mount pinned to revision %s, which a later rotation deleted; the container reads stale content", e.PinnedRevision)
		}
		return kubestale.NotUpdatable, "the file is a subPath mount, which the kubelet never updates"
	}
	if e.Immutable {
		return kubestale.NotUpdatable, "the Secret or ConfigMap is immutable, so the kubelet never updates it"
	}
	if e.EnvOnly {
		return kubestale.NotUpdatable, "the key reaches the container only as environment variable(s) " + strings.Join(e.EnvVars, ", ") +
			", which the kubelet sets at start and never updates; only a restart picks up a new value"
	}
	if e.SandboxedRuntime != "" {
		return kubestale.Unsupported, "the container runs under " + e.SandboxedRuntime + ", which has its own kernel; the host cannot see its files or opens"
	}
	if e.ContainerRestarted {
		return kubestale.Inconclusive, "the container restarted during the run; its new processes read the file at startup"
	}

	// Positive evidence stands even when another part of the run failed.
	if len(e.Opens) > 0 {
		r := fmt.Sprintf("%s (pid %d) opened the current revision", e.Opens[0].Comm, e.Opens[0].PID)
		if len(e.HeldOld) > 0 {
			r += fmt.Sprintf("; %d deleted revision(s) still held open or mapped", len(e.HeldOld))
		}
		return kubestale.OpenedNewRevision, r
	}
	if len(e.HeldOld) > 0 {
		h := e.HeldOld[0]
		if h.Mapped {
			return kubestale.HoldsOldRevision, fmt.Sprintf("pid %d maps a deleted revision into memory: %s", h.PID, h.Path)
		}
		return kubestale.HoldsOldRevision, fmt.Sprintf("pid %d holds a deleted revision open on fd %d: %s", h.PID, h.FD, h.Path)
	}

	if e.Layer1Unsupported != "" {
		return kubestale.Unsupported, "Layer 1 cannot run on this node (" + e.Layer1Unsupported + "); Layer 0 found no deleted revision held open"
	}

	if len(e.Errors) > 0 {
		return kubestale.Inconclusive, "not observed: " + strings.Join(e.Errors, "; ")
	}

	if !e.Layer1Ran {
		return kubestale.NoOldRevisionHeld, "no process of the container holds a deleted revision open; this does not show that the current one was read"
	}

	switch {
	case !e.RotationObserved:
		return kubestale.Inconclusive, "no rotation of the volume was observed in the window"
	case !e.KeyChanged:
		return kubestale.NoChange, "the volume rotated but the watched key's content did not change"
	case !e.ArmedBeforeRotation:
		return kubestale.Inconclusive, "the rotation happened before the observer was armed"
	case e.DroppedEvents > 0:
		return kubestale.Inconclusive, fmt.Sprintf("%d event(s) were lost in the window", e.DroppedEvents)
	}
	return kubestale.NotOpenedWithinWindow, "no process of the container opened the current revision within the window"
}
