// Package volume follows the kubelet's AtomicWriter revisions of a mounted
// Secret or ConfigMap: ..data is a link to the current ..<timestamp>
// directory, swapped with one rename.
//
// The volume is opened once (Open, volume_linux.go) so that nothing inside
// it can redirect kubestale to a file outside it, and watched through that
// open directory with inotify (watch_linux.go), which reports a queue
// overflow the check treats as unobserved.
package volume

// DataLink is the name of the link the kubelet swaps on every update.
const DataLink = "..data"
