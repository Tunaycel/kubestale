package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tunaycel/kubestale/pkg/kubestale"
)

// testCert makes a self-signed certificate for 127.0.0.1.
func testCert(t *testing.T, cn string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

// serve runs a TLS server that presents whatever *cur holds at each
// handshake, and returns its address.
func serve(t *testing.T, cur *atomic.Pointer[tls.Certificate]) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.Load(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func sum(der []byte) [sha256.Size]byte { return sha256.Sum256(der) }

func TestProbe(t *testing.T) {
	oldCert, oldDER := testCert(t, "app-v1")
	newCert, newDER := testCert(t, "app-v2")

	t.Run("expected certificate served", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&newCert)
		rep := Probe(context.Background(), Options{Address: serve(t, &cur), Expected: sum(newDER)})
		if rep.Verdict != kubestale.ServesExpectedCert || rep.Verdict.ExitCode() != 0 {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
		if rep.Evidence.Served.Subject != "CN=app-v2" || rep.Evidence.Attempts != 1 {
			t.Fatalf("evidence: %+v", rep.Evidence)
		}
	})

	t.Run("old certificate served", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&oldCert)
		rep := Probe(context.Background(), Options{Address: serve(t, &cur), Expected: sum(newDER)})
		if rep.Verdict != kubestale.ServesOtherCert || rep.Verdict.ExitCode() != 1 {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
		old := sum(oldDER)
		if rep.Evidence.Served.SHA256 != hex.EncodeToString(old[:]) || rep.Evidence.Matched {
			t.Fatalf("evidence: %+v", rep.Evidence)
		}
	})

	t.Run("no connection", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close() // nothing listens on addr now
		rep := Probe(context.Background(), Options{Address: addr, Expected: sum(newDER), Timeout: 2 * time.Second})
		if rep.Verdict != kubestale.Inconclusive || rep.Verdict.ExitCode() != 3 {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
		if !rep.Evidence.LastAttemptFailed || rep.Evidence.Served != nil {
			t.Fatalf("evidence: %+v", rep.Evidence)
		}
	})

	t.Run("plain TCP, no TLS", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				c.Close()
			}
		}()
		rep := Probe(context.Background(), Options{Address: ln.Addr().String(), Expected: sum(newDER), Timeout: 2 * time.Second})
		if rep.Verdict != kubestale.Inconclusive {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
	})

	t.Run("rotation during the wait", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&oldCert)
		addr := serve(t, &cur)
		time.AfterFunc(300*time.Millisecond, func() { cur.Store(&newCert) })
		rep := Probe(context.Background(), Options{Address: addr, Expected: sum(newDER), Wait: 5 * time.Second, Interval: 100 * time.Millisecond})
		if rep.Verdict != kubestale.ServesExpectedCert {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
		if rep.Evidence.Attempts < 2 || rep.Evidence.MatchedAfterMs == nil || *rep.Evidence.MatchedAfterMs < 200 {
			t.Fatalf("evidence: %+v", rep.Evidence)
		}
	})

	t.Run("wait ends on the old certificate", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&oldCert)
		rep := Probe(context.Background(), Options{Address: serve(t, &cur), Expected: sum(newDER), Wait: 500 * time.Millisecond, Interval: 100 * time.Millisecond})
		if rep.Verdict != kubestale.ServesOtherCert || rep.Evidence.Attempts < 3 {
			t.Fatalf("got %s after %d attempts: %s", rep.Verdict, rep.Evidence.Attempts, rep.Reason)
		}
	})

	t.Run("server gone at the end of the wait", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&oldCert)
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{oldCert}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}
			ln.Close() // one handshake, then nothing listens
		}()
		rep := Probe(context.Background(), Options{Address: ln.Addr().String(), Expected: sum(newDER), Wait: 500 * time.Millisecond, Interval: 100 * time.Millisecond, Timeout: time.Second})
		if rep.Verdict != kubestale.Inconclusive || rep.Evidence.Served == nil {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		var cur atomic.Pointer[tls.Certificate]
		cur.Store(&oldCert)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		rep := Probe(ctx, Options{Address: serve(t, &cur), Expected: sum(newDER), Wait: time.Minute, Interval: 50 * time.Millisecond})
		if rep.Verdict != kubestale.Inconclusive || !strings.Contains(rep.Reason, "interrupted") {
			t.Fatalf("got %s: %s", rep.Verdict, rep.Reason)
		}
		// The evidence stays true to what the attempts saw: the server
		// answered every time, so no attempt is recorded as failed.
		if !rep.Evidence.Interrupted || rep.Evidence.LastAttemptFailed || rep.Evidence.FailedAttempts != 0 || rep.Evidence.Served == nil {
			t.Fatalf("evidence: %+v", rep.Evidence)
		}
	})

	// A wait no longer than the interval still gets a last attempt when the
	// wait ends, so a rotation inside the window is seen.
	for _, c := range []struct {
		name           string
		wait, interval time.Duration
	}{
		{"wait equal to the interval", 400 * time.Millisecond, 400 * time.Millisecond},
		{"wait shorter than the interval", 400 * time.Millisecond, 2 * time.Second},
		{"rotation after the last full interval", 700 * time.Millisecond, 300 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			var cur atomic.Pointer[tls.Certificate]
			cur.Store(&oldCert)
			addr := serve(t, &cur)
			// Rotate after the last full interval but before the deadline.
			time.AfterFunc(c.wait-150*time.Millisecond, func() { cur.Store(&newCert) })
			start := time.Now()
			rep := Probe(context.Background(), Options{Address: addr, Expected: sum(newDER), Wait: c.wait, Interval: c.interval})
			if rep.Verdict != kubestale.ServesExpectedCert || rep.Evidence.Attempts < 2 {
				t.Fatalf("got %s after %d attempts: %s", rep.Verdict, rep.Evidence.Attempts, rep.Reason)
			}
			if el := time.Since(start); el > c.wait+time.Second {
				t.Fatalf("ran %s for a %s wait", el, c.wait)
			}
		})
	}

	t.Run("IPv6 loopback", func(t *testing.T) {
		ln, err := tls.Listen("tcp", "[::1]:0", &tls.Config{Certificates: []tls.Certificate{newCert}})
		if err != nil {
			t.Skip("no IPv6 loopback:", err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		rep := Probe(context.Background(), Options{Address: ln.Addr().String(), Expected: sum(newDER)})
		if rep.Verdict != kubestale.ServesExpectedCert {
			t.Fatalf("%s: got %s: %s", ln.Addr(), rep.Verdict, rep.Reason)
		}
	})
}

func TestExpectedFromPEM(t *testing.T) {
	leaf, leafDER := testCert(t, "leaf")
	_, caDER := testCert(t, "ca")
	certPEM := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	got, err := ExpectedFromPEM([]byte(certPEM(leafDER) + certPEM(caDER)))
	if err != nil || got != sum(leafDER) {
		t.Fatalf("chain: the first certificate must be the expected one: %v", err)
	}
	for name, in := range map[string]string{
		"key after the certificate":   certPEM(leafDER) + keyPEM,
		"key before the certificate":  keyPEM + certPEM(leafDER),
		"key only":                    keyPEM,
		"EC key":                      strings.ReplaceAll(keyPEM, "PRIVATE KEY", "EC PRIVATE KEY"),
		"corrupt key after the cert":  certPEM(leafDER) + "-----BEGIN PRIVATE KEY-----\n!!not base64!!\n-----END PRIVATE KEY-----\n",
		"indented key after the cert": certPEM(leafDER) + "  " + keyPEM,
	} {
		_, err := ExpectedFromPEM([]byte(in))
		if err != ErrPrivateKey {
			t.Errorf("%s: got %v, want ErrPrivateKey", name, err)
		}
		if err != nil && strings.Contains(err.Error(), keyPEM[30:60]) {
			t.Errorf("%s: the error leaks key material", name)
		}
	}
	if _, err := ExpectedFromPEM([]byte("not pem")); err == nil {
		t.Error("garbage: want an error")
	}
}

func TestParseSHA256(t *testing.T) {
	want := sha256.Sum256([]byte("x"))
	h := hex.EncodeToString(want[:])
	colons := strings.ToUpper(h[:2])
	for i := 2; i < len(h); i += 2 {
		colons += ":" + strings.ToUpper(h[i:i+2])
	}
	for _, in := range []string{h, strings.ToUpper(h), colons, "sha256 Fingerprint=" + colons, "sha256:" + h, " " + h + "\n"} {
		got, err := ParseSHA256(in)
		if err != nil || got != want {
			t.Errorf("%q: got %x, %v", in, got, err)
		}
	}
	for _, in := range []string{"", h[:62], h + "00", "zz" + h[2:]} {
		if _, err := ParseSHA256(in); err == nil {
			t.Errorf("%q: want an error", in)
		}
	}
}
