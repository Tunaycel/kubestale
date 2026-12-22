package verdict

import (
	"fmt"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// DecideProbe returns the Layer 2 verdict and its reason. A mismatch is
// reported only when the last attempt completed a handshake: a server that
// could not be reached may be restarting with the new certificate.
func DecideProbe(e kubestale.ProbeEvidence) (kubestale.Verdict, string) {
	if e.Matched && e.Served != nil {
		r := fmt.Sprintf("a new TLS connection was served the expected certificate (sha256 %s)", e.ExpectedSHA256)
		if e.Attempts > 1 && e.MatchedAfterMs != nil {
			r += fmt.Sprintf(" on attempt %d, %d ms after the first", e.Attempts, *e.MatchedAfterMs)
		}
		return kubestale.ServesExpectedCert, r
	}
	if e.Attempts == 0 {
		return kubestale.Inconclusive, "no connection was attempted"
	}
	if e.Interrupted {
		r := fmt.Sprintf("the probe was interrupted after %d attempt(s) and %d ms, before the expected certificate was served", e.Attempts, e.ElapsedMs)
		if e.Served != nil {
			r += fmt.Sprintf("; the last completed handshake was served another certificate (sha256 %s)", e.Served.SHA256)
		}
		return kubestale.Inconclusive, r
	}
	if e.LastAttemptFailed {
		r := "no TLS handshake completed on the last attempt: " + e.LastError
		if e.Served != nil {
			r += fmt.Sprintf("; an earlier attempt was served another certificate (sha256 %s)", e.Served.SHA256)
		}
		return kubestale.Inconclusive, r
	}
	if e.Served == nil {
		return kubestale.Inconclusive, "the handshake completed but no certificate was observed"
	}
	r := fmt.Sprintf("the server presented sha256 %s (subject %q, serial %s), not the expected sha256 %s",
		e.Served.SHA256, e.Served.Subject, e.Served.Serial, e.ExpectedSHA256)
	if e.WaitMs > 0 {
		r += fmt.Sprintf(", in %d attempt(s) over %d ms (wait %d ms)", e.Attempts, e.ElapsedMs, e.WaitMs)
	}
	return kubestale.ServesOtherCert, r
}
