#!/usr/bin/env bash
# run.sh is the end-to-end suite. It runs against a real kind cluster:
# a real kubelet writes the Secret volumes with its AtomicWriter, a real
# rotation swaps ..data, and kubestale runs in a one-shot hostPID pod on the
# node.
#
# Environment:
#   CLUSTER  kind cluster name (default kubestale-e2e)
#   KEEP     1 keeps the cluster after the run
#   TIMEOUT  seconds to wait for the kubelet to apply the rotation (default 180)
#   WINDOW   seconds a Layer 1 check counts opens after the rotation (default 20)
#   USE_IMAGE an already published image to test instead of building one,
#            e.g. ghcr.io/tunaycel/kubestale@sha256:... (docker must be able
#            to pull it)
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows must not rewrite /etc/... arguments

cd "$(dirname "$0")/../.."
CLUSTER=${CLUSTER:-kubestale-e2e}
NODE="${CLUSTER}-control-plane"
NS=kubestale-e2e
IMAGE=kubestale:e2e
TIMEOUT=${TIMEOUT:-180}
WINDOW=${WINDOW:-20}
CTX="kind-${CLUSTER}"
k() { kubectl --context "$CTX" "$@"; }

passed=0
failed=0
results=()

log() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }

cleanup() {
	if [ "${KEEP:-0}" = 1 ]; then
		log "keeping cluster $CLUSTER"
	else
		kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
	fi
}

# --- cluster -----------------------------------------------------------------
if ! kind get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
	log "creating kind cluster $CLUSTER"
	kind create cluster --name "$CLUSTER" --wait 180s >/dev/null
fi
trap cleanup EXIT
log "node $(k get node "$NODE" -o jsonpath='{.status.nodeInfo.kubeletVersion} {.status.nodeInfo.containerRuntimeVersion} kernel {.status.nodeInfo.kernelVersion}')"

if [ -n "${USE_IMAGE:-}" ]; then
	log "testing published image $USE_IMAGE"
	docker pull -q "$USE_IMAGE" >/dev/null
	docker tag "$USE_IMAGE" "$IMAGE"
	log "its version: $(docker run --rm "$IMAGE" version)"
else
	log "building $IMAGE"
	docker build -q -t "$IMAGE" --build-arg VERSION="e2e-$(git rev-parse --short HEAD)" . >/dev/null
fi
if [ -n "${USE_IMAGE:-}" ]; then
	# A pulled multi-arch image has only this platform's layers locally, and
	# kind load exports every platform; export the node's platform alone.
	archive=$(mktemp)
	docker save --platform "linux/$(docker exec "$NODE" uname -m | sed -e s/x86_64/amd64/ -e s/aarch64/arm64/)" -o "$archive" "$IMAGE"
	kind load image-archive "$archive" --name "$CLUSTER" >/dev/null
	rm -f "$archive"
else
	kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null
fi

k delete namespace "$NS" --ignore-not-found --wait >/dev/null
k apply -f test/e2e/manifests/workloads.yaml >/dev/null
k -n "$NS" wait --for=condition=Ready pod --all --timeout=180s >/dev/null
log "workloads ready"

# --- helpers -----------------------------------------------------------------

# host_pid POD prints the node-level PID of the pod's first container, read
# from containerd through crictl on the node.
host_pid() {
	local id
	id=$(k -n "$NS" get pod "$1" -o jsonpath='{.status.containerStatuses[0].containerID}')
	docker exec "$NODE" crictl inspect -o go-template --template '{{.info.pid}}' "${id#containerd://}"
}

# launch NAME CAPS ARG... runs kubestale with ARGs in a one-shot hostPID pod
# on the node, with containerd's CRI socket mounted for -n/--pod targets. It
# runs as the ServiceAccount $SA (default kubestale), which may read pod
# specs, Secrets and ConfigMaps in the suite's namespace. The pod is not privileged: it drops every capability and adds
# CAPS. A scan needs CAP_SYS_PTRACE only, which the kernel requires to read
# another process's fd table, mountinfo and namespace links (ptrace access
# mode PTRACE_MODE_READ).
launch() {
	local name=$1 caps=$2 args
	shift 2
	args=$(printf '"%s", ' "$@")
	k -n "$NS" delete pod "$name" --ignore-not-found --wait >/dev/null
	k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: $name, namespace: $NS }
spec:
  nodeName: $NODE
  serviceAccountName: ${SA:-kubestale}
  hostPID: true
  restartPolicy: Never
  containers:
    - name: kubestale
      image: $IMAGE
      imagePullPolicy: Never
      args: [${args%, }]
      securityContext:
        runAsUser: 0
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        seccompProfile: { type: RuntimeDefault }
        capabilities: { drop: ["ALL"], add: $caps }
      volumeMounts:
        - { name: cri, mountPath: /run/containerd/containerd.sock, readOnly: true }
  volumes:
    - name: cri
      hostPath: { path: /run/containerd/containerd.sock, type: Socket }
EOF
}

# collect NAME [SECONDS] waits for the pod to finish and sets SCAN_EXIT,
# SCAN_REPORT and SCAN_VERDICT.
collect() {
	local name=$1 limit=${2:-120} phase
	for _ in $(seq "$limit"); do
		phase=$(k -n "$NS" get pod "$name" -o jsonpath='{.status.phase}')
		case $phase in Succeeded | Failed) break ;; esac
		sleep 1
	done
	SCAN_EXIT=$(k -n "$NS" get pod "$name" -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}')
	SCAN_REPORT=$(k -n "$NS" logs "$name")
	SCAN_VERDICT=$(grep -oE '"verdict": *"[A-Z_]+"' <<<"$SCAN_REPORT" | grep -oE '[A-Z_]+' | tail -1)
}

# record ID DESCRIPTION VERDICT EXIT compares the last collected result.
record() {
	local id=$1 desc=$2 want=$3 want_exit=$4
	if [ "$SCAN_VERDICT" = "$want" ] && [ "$SCAN_EXIT" = "$want_exit" ]; then
		passed=$((passed + 1))
		results+=("PASS  $id  $desc  -> $SCAN_VERDICT (exit $SCAN_EXIT)")
	else
		failed=$((failed + 1))
		results+=("FAIL  $id  $desc  -> got ${SCAN_VERDICT:-none} (exit ${SCAN_EXIT:-none}), want $want (exit $want_exit)")
		printf '%s\n' "$SCAN_REPORT" >&2
	fi
	log "${results[-1]}"
}

# fail ID MESSAGE records an extra failed assertion.
fail() {
	failed=$((failed + 1))
	results+=("FAIL  $1  $2")
	log "${results[-1]}"
}

# expect ID DESCRIPTION POD MOUNT VERDICT EXIT [CAPS] runs a Layer 0 scan.
expect() {
	local id=$1 desc=$2 pod=$3 mount=$4 want=$5 want_exit=$6 caps=${7:-'["SYS_PTRACE"]'}
	launch "scan-${id,,}" "$caps" scan --pid "$(host_pid "$pod")" --mount "$mount"
	collect "scan-${id,,}"
	record "$id" "$desc" "$want" "$want_exit"
}

# A Layer 1 check loads the eBPF program (CAP_BPF, CAP_PERFMON, and
# CAP_SYS_ADMIN for the fexit attach) and reads the container's /proc entries.
L1_CAPS='["BPF", "PERFMON", "SYS_ADMIN", "SYS_PTRACE"]'
declare -A check_desc check_want check_exit

# arm ID DESCRIPTION POD VOLFLAG VOLUME KEY VERDICT EXIT starts a check before
# the rotation and returns once it reports that it is armed. The check finds
# the container through the CRI by pod name; VOLFLAG is --mount, --secret or
# --configmap.
arm() {
	arm_target "$1" "$2" "$7" "$8" "$3 $4 $5 key $6" -n "$NS" --pod "$3" "$4" "$5" --key "$6"
}

# arm_target ID DESC VERDICT EXIT WHAT TARGET... arms a check on any target.
arm_target() {
	local id=$1 name="check-${1,,}" what=$5
	check_desc[$id]=$2 check_want[$id]=$3 check_exit[$id]=$4
	shift 5
	launch "$name" "$L1_CAPS" check "$@" --wait "${TIMEOUT}s" --window "${WINDOW}s"
	for _ in $(seq 60); do
		if k -n "$NS" logs "$name" 2>/dev/null | grep -q 'armed on'; then
			log "$id armed on $what"
			return
		fi
		case $(k -n "$NS" get pod "$name" -o jsonpath='{.status.phase}') in Succeeded | Failed) break ;; esac
		sleep 1
	done
	log "$id did not arm"
	k -n "$NS" logs "$name" >&2 || true
	exit 1
}

# settle ID waits for an armed check to finish and records it.
settle() {
	collect "check-${1,,}" $((TIMEOUT + WINDOW + 60))
	record "$1" "${check_desc[$1]}" "${check_want[$1]}" "${check_exit[$1]}"
}

# revision POD DIR prints the AtomicWriter revision ..data points at.
revision() { k -n "$NS" exec "$1" -- readlink "$2/..data"; }

# --- before the rotation -----------------------------------------------------

expect E01 "Secret holder before rotation holds the current file" holder /etc/secret NO_OLD_REVISION_HELD 0
expect E02 "Secret subPath is never updated" subpath /etc/app/password NOT_UPDATABLE 1
expect E03 "path that is not a mount" holder /etc/does-not-exist INCONCLUSIVE 3
expect E04 "ConfigMap holder before rotation holds the current file" cfg-holder /etc/cfg NO_OLD_REVISION_HELD 0
expect E05 "ConfigMap subPath is never updated" cfg-holder /etc/one/app.yaml NOT_UPDATABLE 1
expect E06 "projected holder before rotation holds the current file" projected-holder /etc/bundle NO_OLD_REVISION_HELD 0

# E18: the same scan as E01, with the container found through the CRI by pod
# name instead of crictl's PID.
launch scan-e18 '["SYS_PTRACE"]' scan -n "$NS" --pod holder --mount /etc/secret
collect scan-e18
record E18 "scan resolves the container by pod name through the CRI" NO_OLD_REVISION_HELD 0
if ! grep -q "\"pid\": $(host_pid holder)," <<<"$SCAN_REPORT"; then
	fail E18 "the CRI-resolved PID differs from crictl's"
fi

# --- volumes named by Secret, from the pod spec ------------------------------

# pod_scan ID DESCRIPTION VERDICT EXIT ARG... runs kubestale with ARGs, which
# name the target by pod and the volume by Secret.
pod_scan() {
	local id=$1 desc=$2 want=$3 want_exit=$4
	shift 4
	launch "scan-${id,,}" '["SYS_PTRACE"]' "$@"
	collect "scan-${id,,}"
	record "$id" "$desc" "$want" "$want_exit"
}

pod_scan E19 "Secret named instead of its mount path" NO_OLD_REVISION_HELD 0 scan -n "$NS" --pod holder --secret app-secret
if ! grep -q '"mount_path": "/etc/secret"' <<<"$SCAN_REPORT" || ! grep -q '"source": "secret/app-secret"' <<<"$SCAN_REPORT"; then
	fail E19 "the pod spec did not lead to /etc/secret"
fi
pod_scan E20 "Secret key mounted by subPath, found from the spec" NOT_UPDATABLE 1 scan -n "$NS" --pod subpath --secret app-secret --key password
pod_scan E21 "immutable Secret is never updated" NOT_UPDATABLE 1 scan -n "$NS" --pod frozen-holder --secret frozen
if ! grep -q '"immutable": true' <<<"$SCAN_REPORT"; then
	fail E21 "the report does not mark the Secret immutable"
fi
pod_scan E22 "check on an immutable Secret returns without waiting" NOT_UPDATABLE 1 check -n "$NS" --pod frozen-holder --secret frozen --key token
pod_scan E29 "Secret key only in the environment is never updated" NOT_UPDATABLE 1 scan -n "$NS" --pod env-holder --secret app-secret --key password
if ! grep -q '"env_only": true' <<<"$SCAN_REPORT" || ! grep -q '"DB_PASS"' <<<"$SCAN_REPORT"; then
	fail E29 "the report does not name the environment variable"
fi
pod_scan E30 "check on a key only in the environment returns without waiting" NOT_UPDATABLE 1 check -n "$NS" --pod env-holder --secret app-secret --key password
SA=kubestale-pods-only pod_scan E23 "no access to Secrets: immutability unknown, verdict unchanged" NO_OLD_REVISION_HELD 0 scan -n "$NS" --pod holder --secret app-secret
if ! grep -q '"immutable_unknown": true' <<<"$SCAN_REPORT"; then
	fail E23 "the report does not say immutability is unknown"
fi

# --- Layer 1: armed before the rotation --------------------------------------

arm E13 "app spawns a child that rereads the Secret" rereader --secret app-secret password OPENED_NEW_REVISION 0
arm E14 "app reloads on inotify within milliseconds" reloader --mount /etc/secret password OPENED_NEW_REVISION 0
arm E15 "holder never rereads; an exec probe reads the file" holder --mount /etc/secret password HOLDS_OLD_REVISION 1
arm E16 "app read the file once at startup and closed it" reader-once --mount /etc/secret password NOT_OPENED_WITHIN_WINDOW 1
arm E17 "app rereads a disk-backed ConfigMap" cfg-rereader --configmap app-config app.yaml OPENED_NEW_REVISION 0
arm E24 "key projected under another path by items" renamed --secret app-secret password OPENED_NEW_REVISION 0
arm E25 "second check on the same container at once (with E13)" rereader --mount /etc/secret password OPENED_NEW_REVISION 0
arm E26 "shareProcessNamespace: reader reparented to pause" shared-pidns --secret app-secret password OPENED_NEW_REVISION 0
# E31: the same reader, but with --pid no CRI names the pause process, so its
# opens are not counted (the cost of --pid that README.md states).
arm_target E31 "shareProcessNamespace with --pid: reparented reader not counted" NOT_OPENED_WITHIN_WINDOW 1 	"shared-pidns by --pid" --pid "$(host_pid shared-pidns)" --mount /etc/secret --key password
arm E27 "container restarts during the check" restarter --secret app-secret password INCONCLUSIVE 3
arm E28 "another source of a projected volume rotates" projected-mixed --secret side-secret token NO_CHANGE 3

# E27: stop the container after the check is armed; the kubelet restarts it.
restarter_id=$(k -n "$NS" get pod restarter -o jsonpath='{.status.containerStatuses[0].containerID}')
docker exec "$NODE" crictl stop "${restarter_id#containerd://}" >/dev/null
log "stopped restarter's container; the kubelet restarts it"

# --- rotation ----------------------------------------------------------------

watched=("holder /etc/secret" "cfg-holder /etc/cfg" "projected-holder /etc/bundle")
declare -A before
for w in "${watched[@]}"; do before[$w]=$(revision $w); done
log "rotating Secret app-secret and ConfigMap app-config"
start=$(date +%s)
k -n "$NS" patch secret app-secret --type merge -p '{"stringData":{"password":"revision-2"}}' >/dev/null
k -n "$NS" patch configmap app-config --type merge -p '{"data":{"app.yaml":"revision: 2"}}' >/dev/null
for w in "${watched[@]}"; do
	while [ "$(revision $w)" = "${before[$w]}" ]; do
		if [ $(($(date +%s) - start)) -ge "$TIMEOUT" ]; then
			log "kubelet did not apply the rotation to $w within ${TIMEOUT}s"
			exit 1
		fi
		sleep 2
	done
	log "kubelet applied the rotation to $w after $(($(date +%s) - start))s"
	if [ "$w" = "holder /etc/secret" ]; then
		# E15: an exec probe is not the app; its read must not count.
		k -n "$NS" exec holder -- cat /etc/secret/password >/dev/null
	fi
done
# E11: the kubelet syncs each pod's volumes on its own schedule, so the subpath
# pod's copy of the Secret may rotate after the pods above. Its old revision
# directory is deleted only then, which mountinfo shows as //deleted.
until k -n "$NS" exec subpath -- grep -q '//deleted /etc/app/password ' /proc/1/mountinfo; do
	if [ $(($(date +%s) - start)) -ge "$TIMEOUT" ]; then
		log "kubelet did not rotate the subpath pod's Secret volume within ${TIMEOUT}s"
		exit 1
	fi
	sleep 2
done
log "kubelet rotated the subpath pod's Secret volume after $(($(date +%s) - start))s"

# --- after the rotation ------------------------------------------------------

expect E12 "scanner without CAP_SYS_PTRACE never reports clean" holder /etc/secret INCONCLUSIVE 3 '[]'
expect E07 "Secret holder keeps the deleted revision open" holder /etc/secret HOLDS_OLD_REVISION 1
expect E08 "rereader holds nothing" rereader /etc/secret NO_OLD_REVISION_HELD 0
expect E09 "ConfigMap holder keeps the deleted revision open" cfg-holder /etc/cfg HOLDS_OLD_REVISION 1
expect E10 "projected holder keeps the deleted revision open" projected-holder /etc/bundle HOLDS_OLD_REVISION 1
expect E11 "Secret subPath is pinned to a deleted revision" subpath /etc/app/password NOT_UPDATABLE 1
if ! grep -q '"pinned_revision_deleted": true' <<<"$SCAN_REPORT"; then
	failed=$((failed + 1))
	results+=("FAIL  E11  report does not mark the pinned revision as deleted")
	log "${results[-1]}"
fi

# --- Layer 1 results -----------------------------------------------------------

for id in E13 E14 E15 E16 E17 E24 E25 E26 E31 E27 E28; do settle "$id"; done
collect check-e24 1
if ! grep -q '"key": "db/pass"' <<<"$SCAN_REPORT"; then
	fail E24 "the key was not mapped to its items path db/pass"
fi
collect check-e15 1
if grep -q '"opens"' <<<"$SCAN_REPORT"; then
	fail E15 "the exec probe's read was counted as an open"
fi
collect check-e26 1
if ! grep -q '"sandbox_pid": [1-9]' <<<"$SCAN_REPORT"; then
	fail E26 "the report names no sandbox process"
fi
collect check-e27 1
if ! grep -q '"container_restarted": true' <<<"$SCAN_REPORT"; then
	fail E27 "the restart is not named"
fi

# --- summary -----------------------------------------------------------------
echo
printf '%s\n' "${results[@]}"
echo
echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
