package verdict

import (
	"testing"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

func TestDecide(t *testing.T) {
	armed := kubestale.Evidence{Layer1Ran: true, RotationObserved: true, KeyChanged: true, ArmedBeforeRotation: true}
	with := func(f func(*kubestale.Evidence)) kubestale.Evidence { e := armed; f(&e); return e }
	held := []kubestale.HeldFile{{PID: 10, FD: 3, Path: "/etc/s/..2026_11_14/db (deleted)"}}
	opens := []kubestale.Open{{PID: 11, Comm: "app"}}

	cases := []struct {
		name string
		e    kubestale.Evidence
		want kubestale.Verdict
	}{
		{"subPath wins over everything", with(func(e *kubestale.Evidence) { e.SubPath = true; e.Opens = opens }), kubestale.NotUpdatable},
		{"immutable", kubestale.Evidence{Immutable: true}, kubestale.NotUpdatable},
		{"environment only", kubestale.Evidence{EnvOnly: true, EnvVars: []string{"DB_PASS"}}, kubestale.NotUpdatable},
		{"environment beside a volume", kubestale.Evidence{EnvVars: []string{"DB_PASS"}, HeldOld: held}, kubestale.HoldsOldRevision},
		{"mapped old revision", kubestale.Evidence{HeldOld: []kubestale.HeldFile{{PID: 10, FD: -1, Mapped: true, Path: "/etc/s/x (deleted)"}}}, kubestale.HoldsOldRevision},
		{"restart is never negative", with(func(e *kubestale.Evidence) { e.ContainerRestarted = true }), kubestale.Inconclusive},
		{"open seen", with(func(e *kubestale.Evidence) { e.Opens = opens }), kubestale.OpenedNewRevision},
		{"open stands despite errors", with(func(e *kubestale.Evidence) { e.Opens = opens; e.Errors = []string{"x"} }), kubestale.OpenedNewRevision},
		{"held old, layer 0 only", kubestale.Evidence{HeldOld: held}, kubestale.HoldsOldRevision},
		{"nothing held, layer 0 only", kubestale.Evidence{}, kubestale.NoOldRevisionHeld},
		{"layer 0 error", kubestale.Evidence{Errors: []string{"read /proc/1/fd: permission denied"}}, kubestale.Inconclusive},
		{"no rotation", with(func(e *kubestale.Evidence) { e.RotationObserved = false }), kubestale.Inconclusive},
		{"content unchanged", with(func(e *kubestale.Evidence) { e.KeyChanged = false }), kubestale.NoChange},
		{"armed late", with(func(e *kubestale.Evidence) { e.ArmedBeforeRotation = false }), kubestale.Inconclusive},
		{"dropped events", with(func(e *kubestale.Evidence) { e.DroppedEvents = 1 }), kubestale.Inconclusive},
		{"read error", with(func(e *kubestale.Evidence) { e.Errors = []string{"ringbuf closed"} }), kubestale.Inconclusive},
		{"sandboxed runtime", with(func(e *kubestale.Evidence) { e.SandboxedRuntime = "io.containerd.runsc.v1"; e.Opens = opens }), kubestale.Unsupported},
		{"layer 1 unsupported", kubestale.Evidence{Layer1Unsupported: "no BTF"}, kubestale.Unsupported},
		{"held old beats unsupported", kubestale.Evidence{Layer1Unsupported: "no BTF", HeldOld: held}, kubestale.HoldsOldRevision},
		{"clean window", armed, kubestale.NotOpenedWithinWindow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reason := Decide(c.e)
			if got != c.want {
				t.Fatalf("Decide() = %s (%s), want %s", got, reason, c.want)
			}
			if reason == "" {
				t.Fatal("empty reason")
			}
		})
	}
}
