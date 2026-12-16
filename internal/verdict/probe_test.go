package verdict

import (
	"testing"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

func TestDecideProbe(t *testing.T) {
	served := &kubestale.ServedCert{SHA256: "aa", Subject: "CN=old", Serial: "1"}
	ms := int64(1200)
	cases := []struct {
		name string
		e    kubestale.ProbeEvidence
		want kubestale.Verdict
	}{
		{"match", kubestale.ProbeEvidence{Attempts: 1, Matched: true, Served: served}, kubestale.ServesExpectedCert},
		{"match after retries", kubestale.ProbeEvidence{Attempts: 3, FailedAttempts: 1, Matched: true, MatchedAfterMs: &ms, Served: served}, kubestale.ServesExpectedCert},
		{"other certificate", kubestale.ProbeEvidence{Attempts: 1, Served: served}, kubestale.ServesOtherCert},
		{"other certificate over a wait", kubestale.ProbeEvidence{Attempts: 5, WaitMs: 10000, Served: served}, kubestale.ServesOtherCert},
		{"no connection", kubestale.ProbeEvidence{Attempts: 1, FailedAttempts: 1, LastAttemptFailed: true, LastError: "connection refused"}, kubestale.Inconclusive},
		{"last attempt failed after a mismatch", kubestale.ProbeEvidence{Attempts: 2, FailedAttempts: 1, LastAttemptFailed: true, Served: served}, kubestale.Inconclusive},
		{"no attempt", kubestale.ProbeEvidence{}, kubestale.Inconclusive},
		{"interrupted after a mismatch", kubestale.ProbeEvidence{Attempts: 2, Served: served, Interrupted: true}, kubestale.Inconclusive},
		{"interrupted before any handshake", kubestale.ProbeEvidence{Attempts: 1, FailedAttempts: 1, LastAttemptFailed: true, Interrupted: true}, kubestale.Inconclusive},
		{"match wins over interruption", kubestale.ProbeEvidence{Attempts: 1, Matched: true, Served: served, Interrupted: true}, kubestale.ServesExpectedCert},
		{"handshake without a certificate", kubestale.ProbeEvidence{Attempts: 1}, kubestale.Inconclusive},
	}
	for _, c := range cases {
		got, reason := DecideProbe(c.e)
		if got != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, got, reason, c.want)
		}
		if reason == "" {
			t.Errorf("%s: empty reason", c.name)
		}
	}
}
