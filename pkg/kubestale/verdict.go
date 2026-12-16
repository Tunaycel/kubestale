// Package kubestale reports whether processes in a container picked up a
// rotated Secret or ConfigMap file. The signal is file-level: it shows which
// revision of a file a process holds or opened, never what it does with the
// value. See docs/architecture.md.
package kubestale

// Verdict names what was observed. No verdict claims that an application
// uses a value.
type Verdict string

const (
	// OpenedNewRevision: a process of the target container, excluding exec'd
	// processes, opened the current revision for reading.
	OpenedNewRevision Verdict = "OPENED_NEW_REVISION"
	// HoldsOldRevision: a process of the target container holds a deleted
	// revision of the file open.
	HoldsOldRevision Verdict = "HOLDS_OLD_REVISION"
	// NoOldRevisionHeld: a procfs scan found no deleted revision held open.
	// It does not show that any process read the current revision.
	NoOldRevisionHeld Verdict = "NO_OLD_REVISION_HELD"
	// NotOpenedWithinWindow: the observer was armed before the rotation, lost
	// no events, and saw no open of the current revision in the window.
	NotOpenedWithinWindow Verdict = "NOT_OPENED_WITHIN_WINDOW"
	// NotUpdatable: the file never changes in place (subPath mount or an
	// immutable Secret or ConfigMap).
	NotUpdatable Verdict = "NOT_UPDATABLE"
	// NoChange: the rotation did not change the watched key's content.
	NoChange Verdict = "NO_CHANGE"
	// Inconclusive: something needed for a verdict was not observed.
	Inconclusive Verdict = "INCONCLUSIVE"
	// Unsupported: the node cannot run the requested layer.
	Unsupported Verdict = "UNSUPPORTED"

	// ServesExpectedCert: a new TLS connection was served the expected
	// certificate (Layer 2).
	ServesExpectedCert Verdict = "SERVES_EXPECTED_CERT"
	// ServesOtherCert: the last new TLS connection completed and was served
	// a certificate other than the expected one (Layer 2).
	ServesOtherCert Verdict = "SERVES_OTHER_CERT"
)

// ExitCode maps a verdict to the CLI's exit code: 0 nothing stale was found,
// 1 a stale or non-updatable file, 3 nothing could be decided. 2 is reserved
// for usage and setup errors.
func (v Verdict) ExitCode() int {
	switch v {
	case OpenedNewRevision, NoOldRevisionHeld, ServesExpectedCert:
		return 0
	case HoldsOldRevision, NotOpenedWithinWindow, NotUpdatable, ServesOtherCert:
		return 1
	default:
		return 3
	}
}
