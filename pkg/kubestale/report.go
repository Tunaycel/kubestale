package kubestale

// Report is the JSON document every mode produces.
type Report struct {
	Verdict  Verdict  `json:"verdict"`
	Reason   string   `json:"reason"`
	Target   Target   `json:"target"`
	Evidence Evidence `json:"evidence"`
}

// Target names the file under test. PID is the host PID of the container's
// init process; MountPath is the volume's path inside the container.
type Target struct {
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
	PID       int    `json:"pid"`
	// SandboxPID is the pod's pause process when the pod shares one PID
	// namespace; processes reparented to it count as the container's.
	SandboxPID int    `json:"sandbox_pid,omitempty"`
	MountPath  string `json:"mount_path"`
	// Source is the Secret or ConfigMap ("secret/db-creds") when the target
	// was named by it; Key is then the key's file inside the volume.
	Source string `json:"source,omitempty"`
	Key    string `json:"key,omitempty"`
}

// Evidence is everything a verdict was decided from. A field the run did not
// observe stays at its zero value and is named in the report's reason.
type Evidence struct {
	// Volume.
	Device    string `json:"device,omitempty"` // major:minor from mountinfo
	FSType    string `json:"fs_type,omitempty"`
	SubPath   bool   `json:"sub_path"`
	Immutable bool   `json:"immutable"`
	// ImmutableUnknown: the source was named but the API server did not
	// allow reading it, so Immutable was not determined.
	ImmutableUnknown bool `json:"immutable_unknown,omitempty"`
	// EnvVars are the container's environment variables that take the key
	// (env valueFrom, or envFrom of the whole source, as "envFrom <prefix>*").
	// The kubelet sets them when the container starts and never updates them.
	EnvVars []string `json:"env_vars,omitempty"`
	// EnvOnly: the key reaches the container only through EnvVars; no
	// volume of the container projects it.
	EnvOnly bool `json:"env_only,omitempty"`
	// For a subPath: the AtomicWriter revision the mount is pinned to, and
	// whether the kubelet has deleted it since (a later rotation happened).
	PinnedRevision        string `json:"pinned_revision,omitempty"`
	PinnedRevisionDeleted bool   `json:"pinned_revision_deleted,omitempty"`

	// Layer 0: procfs scan.
	HeldOld []HeldFile `json:"held_old,omitempty"`

	// Layer 1: eBPF open tracing. Layer1Unsupported names why the node
	// cannot run it; Layer 0 still ran.
	Layer1Ran           bool   `json:"layer1_ran"`
	Layer1Unsupported   string `json:"layer1_unsupported,omitempty"`
	ArmedBeforeRotation bool   `json:"armed_before_rotation"`
	RotationObserved    bool   `json:"rotation_observed"`
	KeyChanged          bool   `json:"key_changed"`
	Opens               []Open `json:"opens,omitempty"`
	DroppedEvents       uint64 `json:"dropped_events"`

	// Window, CLOCK_MONOTONIC nanoseconds: the observer was armed at
	// ArmedAtNs; the first rotation that changed the key was seen at
	// RotatedAtNs; the window closed at WindowEndNs.
	ArmedAtNs   uint64 `json:"armed_at_ns,omitempty"`
	RotatedAtNs uint64 `json:"rotated_at_ns,omitempty"`
	WindowEndNs uint64 `json:"window_end_ns,omitempty"`

	// SandboxedRuntime names a runtime that runs the container in its own
	// kernel (gVisor, Kata). The host sees neither its processes' files nor
	// their opens, so no layer can observe anything.
	SandboxedRuntime string `json:"sandboxed_runtime,omitempty"`

	// Run problems. Any of them keeps a negative verdict from being reported.
	ContainerRestarted bool     `json:"container_restarted"`
	Errors             []string `json:"errors,omitempty"`
}

// HeldFile is an open descriptor, or a memory mapping, whose file was
// deleted.
type HeldFile struct {
	PID int `json:"pid"`
	// FD is the descriptor; -1 for a mapping.
	FD int `json:"fd"`
	// Mapped: the process maps the file into memory (mmap) and may hold no
	// descriptor for it.
	Mapped bool   `json:"mapped,omitempty"`
	Path   string `json:"path"`
}

// Open is one observed open of the current revision.
type Open struct {
	PID       uint32 `json:"pid"`
	Comm      string `json:"comm"`
	LatencyMs int64  `json:"latency_ms"`
}
