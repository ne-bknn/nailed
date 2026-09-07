package enroll

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ACME Renewal Information (RFC 9773) client and the renewal decision of
// docs/ATTESTATION.md §5: renew inside the RA's suggested window, or — when
// the RA serves no ARI — when less than a third of the validity remains.

// ErrNoARI is returned by RenewalInfo when the directory has no renewalInfo
// resource; callers fall back to the validity-based rule.
var ErrNoARI = errors.New("enroll: directory has no renewalInfo endpoint")

// RenewalWindow is the RA's suggested renewal window for one certificate.
type RenewalWindow struct {
	Start time.Time
	End   time.Time
	// ExplanationURL is optional human-readable context from the RA.
	ExplanationURL string
}

// maxARIBody bounds the renewalInfo response (and the directory) size.
const maxARIBody = 1 << 16

// RenewalInfo fetches the suggested renewal window for certDER from the
// directory's renewalInfo resource. ErrNoARI when the directory has none.
func RenewalInfo(ctx context.Context, directory string, certDER []byte) (*RenewalWindow, error) {
	client := &http.Client{Timeout: defaultHTTPTimeout}
	ariURL, err := renewalInfoURL(ctx, client, directory)
	if err != nil {
		return nil, err
	}
	id, err := ARICertID(certDER)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(ariURL, "/")+"/"+id, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll: renewal info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxARIBody))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("enroll: renewal info: HTTP %d: %s", resp.StatusCode, raw)
	}
	w, err := parseRenewalWindow(raw)
	if err != nil {
		return nil, fmt.Errorf("enroll: renewal info: %w", err)
	}
	return w, nil
}

// renewalInfoURL reads the directory and returns its renewalInfo entry.
func renewalInfoURL(ctx context.Context, client *http.Client, directory string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directory, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("enroll: directory: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("enroll: directory: HTTP %d", resp.StatusCode)
	}
	var dir struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxARIBody)).Decode(&dir); err != nil {
		return "", fmt.Errorf("enroll: directory: %w", err)
	}
	if dir.RenewalInfo == "" {
		return "", ErrNoARI
	}
	return dir.RenewalInfo, nil
}

// ARICertID is the RFC 9773 §4.1 certificate identifier:
// base64url(AKI keyIdentifier) "." base64url(serial DER INTEGER content).
func ARICertID(certDER []byte) (string, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", fmt.Errorf("enroll: ari: parse certificate: %w", err)
	}
	if len(cert.AuthorityKeyId) == 0 {
		return "", errors.New("enroll: ari: certificate has no authority key identifier")
	}
	if cert.SerialNumber == nil {
		return "", errors.New("enroll: ari: certificate has no serial")
	}
	// asn1.Marshal of a *big.Int yields a complete INTEGER TLV; the
	// identifier wants only the content octets.
	tlv, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("enroll: ari: serial: %w", err)
	}
	content, err := derContent(tlv)
	if err != nil {
		return "", fmt.Errorf("enroll: ari: serial: %w", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(cert.AuthorityKeyId) + "." + enc.EncodeToString(content), nil
}

// derContent strips the tag and length of a single DER TLV.
func derContent(tlv []byte) ([]byte, error) {
	const (
		minTLV       = 2    // tag + short-form length
		longFormFlag = 0x80 // length byte: high bit set → long form
		longFormMask = 0x7f // length byte: low bits = number of length octets
	)
	if len(tlv) < minTLV {
		return nil, errors.New("short TLV")
	}
	hdr := minTLV
	length := int(tlv[1])
	if tlv[1]&longFormFlag != 0 {
		n := int(tlv[1] & longFormMask)
		if n == 0 || n > 4 || len(tlv) < hdr+n {
			return nil, errors.New("bad DER length")
		}
		length = 0
		for _, b := range tlv[hdr : hdr+n] {
			length = length<<8 | int(b)
		}
		hdr += n
	}
	if len(tlv) != hdr+length {
		return nil, errors.New("TLV length mismatch")
	}
	return tlv[hdr:], nil
}

// parseRenewalWindow decodes a renewalInfo response body.
func parseRenewalWindow(raw []byte) (*RenewalWindow, error) {
	var doc struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	w := &RenewalWindow{
		Start:          doc.SuggestedWindow.Start,
		End:            doc.SuggestedWindow.End,
		ExplanationURL: doc.ExplanationURL,
	}
	if w.Start.IsZero() || w.End.IsZero() {
		return nil, errors.New("suggestedWindow missing start or end")
	}
	if w.End.Before(w.Start) {
		return nil, errors.New("suggestedWindow ends before it starts")
	}
	return w, nil
}

// renewalFraction is the share of the validity that must remain before a
// certificate without ARI is renewed: renew when less than 1/3 remains.
const renewalFraction = 3

// NeedsRenewal is the renewal decision. With an ARI window the certificate
// is renewed once now reaches the window start (no random instant inside
// the window is persisted; the hourly timer with RandomizedDelaySec spreads
// the load instead). Without ARI it is renewed when less than a third of the
// validity remains, or when the validity is empty or inverted.
func NeedsRenewal(now, notBefore, notAfter time.Time, window *RenewalWindow) bool {
	if window != nil {
		return !now.Before(window.Start)
	}
	validity := notAfter.Sub(notBefore)
	if validity <= 0 {
		return true
	}
	remaining := notAfter.Sub(now)
	return remaining < validity/renewalFraction
}
