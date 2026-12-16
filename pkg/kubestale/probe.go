package kubestale

import "time"

// ProbeReport is the JSON document `kubestale probe` (Layer 2) produces. It
// compares the leaf certificate a TLS server serves on a new connection with
// the one the caller expects. It does not verify the server's identity: it is
// no substitute for normal TLS verification.
type ProbeReport struct {
	Verdict  Verdict       `json:"verdict"`
	Reason   string        `json:"reason"`
	Target   ProbeTarget   `json:"target"`
	Evidence ProbeEvidence `json:"evidence"`
}

// ProbeTarget is the TLS endpoint that was probed.
type ProbeTarget struct {
	Address string `json:"address"`
	// ServerName is the SNI sent; empty when it was taken from Address.
	ServerName string `json:"server_name,omitempty"`
}

// ProbeEvidence is everything a probe verdict was decided from.
type ProbeEvidence struct {
	// ExpectedSHA256 is the SHA-256 of the expected certificate's DER, in
	// lowercase hex.
	ExpectedSHA256 string `json:"expected_sha256"`
	// WaitMs is how long the probe kept retrying for the expected
	// certificate; 0 means one attempt.
	WaitMs int64 `json:"wait_ms"`
	// Attempts counts the connections tried; FailedAttempts those that did
	// not complete a handshake.
	Attempts       int `json:"attempts"`
	FailedAttempts int `json:"failed_attempts"`

	// Matched: a handshake served the expected certificate, MatchedAfterMs
	// after the first attempt started. The probe stops at the first match.
	Matched        bool   `json:"matched"`
	MatchedAfterMs *int64 `json:"matched_after_ms,omitempty"`

	// Served is the leaf certificate of the last handshake that completed.
	Served *ServedCert `json:"served,omitempty"`

	// LastAttemptFailed: the last attempt did not complete a handshake, so
	// what the server serves now was not observed. LastError is the most
	// recent failure.
	LastAttemptFailed bool   `json:"last_attempt_failed"`
	LastError         string `json:"last_error,omitempty"`

	// ElapsedMs is how long the probe actually ran, from the first attempt
	// to the end of the last one. It can exceed WaitMs by up to one
	// per-attempt timeout.
	ElapsedMs int64 `json:"elapsed_ms"`

	// Interrupted: the probe was stopped (signal or cancelled context)
	// before it found the expected certificate or its wait ended.
	Interrupted bool `json:"interrupted,omitempty"`
}

// ServedCert describes a certificate a server presented. Only public parts
// of the certificate are reported.
type ServedCert struct {
	SHA256     string    `json:"sha256"`
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	Serial     string    `json:"serial"` // hex
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	TLSVersion string    `json:"tls_version"`
}
