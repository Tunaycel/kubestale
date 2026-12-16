// Package probe is Layer 2: it opens new TLS connections to an endpoint and
// compares the leaf certificate the server presents with the one the caller
// expects. It needs network access to the endpoint and nothing on the node.
//
// It does not verify the server's identity (chain, name, validity): the
// fingerprint comparison is the whole check, and it is no substitute for
// normal TLS verification. Only certificates are read; a private key is
// never parsed or reported.
package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Tunaycel/kubestale/internal/verdict"
	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

const (
	DefaultInterval = 2 * time.Second
	DefaultTimeout  = 10 * time.Second
)

// Options configures a probe. Zero values take the defaults above.
type Options struct {
	// Address is host:port.
	Address string
	// ServerName is the SNI to send; empty takes the host from Address.
	ServerName string
	// Expected is the SHA-256 of the expected certificate's DER.
	Expected [sha256.Size]byte
	// Wait is how long to keep trying for the expected certificate; 0 makes
	// one attempt.
	Wait time.Duration
	// Interval is the pause between attempts.
	Interval time.Duration
	// Timeout bounds each attempt, connection and handshake.
	Timeout time.Duration
}

// Probe connects to o.Address until it is served the expected certificate,
// o.Wait passes or ctx ends, and reports what it saw.
func Probe(ctx context.Context, o Options) kubestale.ProbeReport {
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	ev := kubestale.ProbeEvidence{
		ExpectedSHA256: hex.EncodeToString(o.Expected[:]),
		WaitMs:         o.Wait.Milliseconds(),
	}
	start := time.Now()
	deadline := start.Add(o.Wait)
	interrupted := false
	for {
		ev.Attempts++
		cert, version, err := handshake(ctx, o)
		if err != nil {
			ev.FailedAttempts++
			ev.LastAttemptFailed = true
			ev.LastError = err.Error()
		} else {
			ev.LastAttemptFailed = false
			ev.Served = describe(cert, version)
			if sha256.Sum256(cert.Raw) == o.Expected {
				ev.Matched = true
				ms := time.Since(start).Milliseconds()
				ev.MatchedAfterMs = &ms
				break
			}
		}
		if ctx.Err() != nil {
			interrupted = true
			break
		}
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		// Sleep at most until the deadline, so the last attempt runs when
		// the wait ends and a rotation late in the window is still seen.
		t := time.NewTimer(min(o.Interval, left))
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
		if ctx.Err() != nil {
			interrupted = true
			break
		}
	}
	ev.ElapsedMs = time.Since(start).Milliseconds()
	// Set only where the loop stopped because of the context, never when
	// the wait ended first; what the attempts saw stays as it was and
	// internal/verdict decides what an interruption means.
	ev.Interrupted = interrupted
	rep := kubestale.ProbeReport{
		Target:   kubestale.ProbeTarget{Address: o.Address, ServerName: o.ServerName},
		Evidence: ev,
	}
	rep.Verdict, rep.Reason = verdict.DecideProbe(ev)
	return rep
}

// handshake opens one new connection and returns the leaf certificate. The
// config has no session cache, so every handshake is a full one and the
// server presents its certificate again.
func handshake(ctx context.Context, o Options) (*x509.Certificate, uint16, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName: o.ServerName,
		// The identity is deliberately not verified: the probe compares
		// fingerprints and must see a self-signed or expired certificate too.
		InsecureSkipVerify: true, //nolint:gosec // see the package comment
	}}
	conn, err := d.DialContext(ctx, "tcp", o.Address)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, 0, errors.New("the server presented no certificate")
	}
	return state.PeerCertificates[0], state.Version, nil
}

func describe(c *x509.Certificate, version uint16) *kubestale.ServedCert {
	sum := sha256.Sum256(c.Raw)
	return &kubestale.ServedCert{
		SHA256:     hex.EncodeToString(sum[:]),
		Subject:    c.Subject.String(),
		Issuer:     c.Issuer.String(),
		Serial:     c.SerialNumber.Text(16),
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		TLSVersion: tls.VersionName(version),
	}
}

// ErrPrivateKey is returned for PEM input that contains a private key.
var ErrPrivateKey = errors.New("the file contains a private key; pass the certificate only (tls.crt, not tls.key)")

// ExpectedFromPEM returns the SHA-256 of the first certificate in PEM data
// (the leaf of a chain). Data holding a private key is refused without the
// key being parsed.
func ExpectedFromPEM(data []byte) ([sha256.Size]byte, error) {
	var (
		sum   [sha256.Size]byte
		found bool
	)
	// Checked on the raw bytes first, so a key block pem.Decode would skip
	// (corrupt base64, indented header) is refused too.
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return sum, ErrPrivateKey
	}
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" || found {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("the first certificate does not parse: %w", err)
		}
		sum, found = sha256.Sum256(b.Bytes), true
	}
	if !found {
		return [sha256.Size]byte{}, errors.New("no PEM CERTIFICATE block found")
	}
	return sum, nil
}

// ParseSHA256 reads a SHA-256 fingerprint as hex, with or without colons or
// spaces (openssl x509 -fingerprint -sha256 prints AA:BB:...), and an
// optional "sha256:" or "SHA256 Fingerprint=" prefix.
func ParseSHA256(s string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "="); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.NewReplacer(":", "", " ", "").Replace(s)
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return sum, fmt.Errorf("not a SHA-256 fingerprint (64 hex digits): %q", s)
	}
	copy(sum[:], b)
	return sum, nil
}

// SplitAddress checks that addr is host:port.
func SplitAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || port == "" {
		return fmt.Errorf("%q: want host:port", addr)
	}
	return nil
}
