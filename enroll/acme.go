package enroll

import (
	"context"
	"crypto"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/crypto/acme"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// Attester produces the device-attest-01 challenge response for a key
// authorization (docs/ATTESTATION.md §7). Platform agents implement it over
// their hardware: TPM2_Certify with SHA-256(keyAuthorization) as
// qualifyingData on Linux/Windows, App Attest on macOS.
type Attester interface {
	Attest(ctx context.Context, keyAuthorization string) (attobj.ChallengeResponse, error)
}

// Input is one enrollment run (docs/ATTESTATION.md §7). The hardware key
// never appears here: the account key is a software signer, the hardware key
// only signs the CSR via NewCSR and the attestation via Attester.
type Input struct {
	// HTTPClient handles all ACME requests; nil uses a 30-second request timeout.
	HTTPClient *http.Client
	// Progress receives stage and retry messages, without credentials or payloads.
	Progress func(string)
	// Directory is the tier's ACME directory URL.
	Directory string
	// EAB is the single-use external-account-binding credential for a first
	// enrollment; nil when AccountURL names a persisted account.
	EAB *EAB
	// AccountKey signs the ACME JWS envelopes. Persisted by the agent so that
	// renewals need no SSO (docs/ATTESTATION.md §5).
	AccountKey crypto.Signer
	// AccountURL is the kid of a persisted account; empty means newAccount
	// with EAB.
	AccountURL string
	// HardwareModule is the order identifier (docs/ATTESTATION.md §2).
	HardwareModule attobj.HardwareModule
	// Attester answers the device-attest-01 challenge. nil posts {} which
	// only a stub-mode RA accepts (docs/ATTESTATION.md §6).
	Attester Attester
	// NewCSR returns a PKCS#10 DER signed by the hardware-resident key.
	NewCSR func() ([]byte, error)
}

// Result carries the issued certificate and the account to persist.
type Result struct {
	// DER certificates, leaf first.
	DER [][]byte
	// AccountURL is the ACME account (kid) the certificate was issued under;
	// persist it next to AccountKey for renewal.
	AccountURL string
}

// LeafPEM returns the end-entity certificate, PEM-encoded.
func (r *Result) LeafPEM() []byte { return pemChain(r.DER[:1]) }

// ChainPEM returns the full chain (leaf included), PEM-encoded.
func (r *Result) ChainPEM() []byte { return pemChain(r.DER) }

// Enroll runs the ACME flow (ra/PLAN.md §8): newAccount with EAB (or the
// persisted account), an order for the hardware-module identifier, the
// device-attest-01 challenge answered by Attester, finalize with the
// hardware CSR, certificate download.
func Enroll(ctx context.Context, in Input) (*Result, error) {
	if err := validateInput(&in); err != nil {
		return nil, err
	}
	client := in.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	progress := in.Progress
	if progress == nil {
		progress = func(string) {}
	}
	cl := &acme.Client{
		Key: in.AccountKey, DirectoryURL: in.Directory, HTTPClient: client,
		RetryBackoff: enrollmentBackoff(progress), //nolint:bodyclose // ACME owns and closes the response; this callback only inspects it.
	}

	accountURL := in.AccountURL
	if accountURL == "" {
		progress("Registering ACME account")
		acct, err := registerAccount(ctx, cl, *in.EAB)
		if err != nil {
			return nil, err
		}
		accountURL = acct.URI
	} else {
		cl.KID = acme.KeyID(accountURL)
	}

	progress("Discovering ACME directory")
	dir, err := cl.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("enroll: directory: %w", err)
	}

	progress("Creating ACME order")
	order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{
		{Type: "hardware-module", Value: in.HardwareModule.String()},
	})
	if err != nil {
		return nil, fmt.Errorf("enroll: create order: %w", err)
	}

	responder := &challengeResponder{
		client:     client,
		key:        in.AccountKey,
		accountURL: accountURL,
		nonceURL:   dir.NonceURL,
		attester:   in.Attester,
		progress:   progress,
	}
	for _, authzURL := range order.AuthzURLs {
		if err = satisfyAuthorization(ctx, cl, responder, authzURL); err != nil {
			return nil, err
		}
	}

	res, err := finalizeOrder(ctx, cl, order, in.NewCSR, progress)
	if err != nil {
		return nil, err
	}
	res.AccountURL = accountURL
	return res, nil
}

func validateInput(in *Input) error {
	if in.NewCSR == nil || in.AccountKey == nil {
		return errors.New("enroll: NewCSR and AccountKey are required")
	}
	if in.Directory == "" {
		return errors.New("enroll: Directory is required")
	}
	if in.AccountURL == "" && in.EAB == nil {
		return errors.New("enroll: EAB is required without a persisted AccountURL")
	}
	if err := in.HardwareModule.Validate(); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	return nil
}

// Revoke revokes certDER through the ACME revokeCert resource
// (RFC 8555 §7.6) signed by the persisted account key (kid = accountURL).
// The reason is an RFC 5280 CRLReason code; 0 is unspecified.
func Revoke(
	ctx context.Context, directory string, accountKey crypto.Signer, accountURL string, certDER []byte, reason int,
) error {
	if accountKey == nil || accountURL == "" {
		return errors.New("enroll: revoke needs the account key and URL")
	}
	cl := &acme.Client{Key: accountKey, DirectoryURL: directory, KID: acme.KeyID(accountURL)}
	if err := cl.RevokeCert(ctx, nil, certDER, acme.CRLReasonCode(reason)); err != nil {
		return fmt.Errorf("enroll: revoke: %w", err)
	}
	return nil
}

// IsAccountRejected reports whether err says the RA no longer accepts the
// persisted account (accountDoesNotExist or unauthorized problems); the
// agent then falls back to SSO + EAB + newAccount (docs/ATTESTATION.md §5).
func IsAccountRejected(err error) bool {
	var ae *acme.Error
	if !errors.As(err, &ae) {
		return false
	}
	typ := strings.ToLower(ae.ProblemType)
	return strings.HasSuffix(typ, ":accountdoesnotexist") || strings.HasSuffix(typ, ":unauthorized") ||
		strings.HasSuffix(typ, ":useractionrequired")
}

// registerAccount creates the ACME account bound to the minted EAB
// credential (ra/PLAN.md §8 step 3).
func registerAccount(ctx context.Context, cl *acme.Client, eab EAB) (*acme.Account, error) {
	acct, err := cl.Register(ctx, &acme.Account{
		ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab.KeyID, Key: eab.HMACKey},
	}, acme.AcceptTOS)
	if err != nil {
		return nil, fmt.Errorf("enroll: register account: %w", err)
	}
	return acct, nil
}

// satisfyAuthorization drives one pending authorization through the
// device-attest-01 challenge and waits for the RA's verdict.
func satisfyAuthorization(
	ctx context.Context, cl *acme.Client, responder *challengeResponder, authzURL string,
) error {
	responder.progress("Fetching device authorization")
	authz, err := cl.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("enroll: get authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}
	chal := deviceAttestChallenge(authz)
	if chal == nil {
		return errors.New("enroll: authorization offers no device-attest-01 challenge")
	}
	if err := responder.respond(ctx, chal); err != nil {
		return err
	}
	responder.progress("Waiting for device authorization")
	if _, err := cl.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("enroll: authorization failed: %w", err)
	}
	return nil
}

func deviceAttestChallenge(authz *acme.Authorization) *acme.Challenge {
	for _, c := range authz.Challenges {
		if c.Type == "device-attest-01" {
			return c
		}
	}
	return nil
}

// challengeResponder builds and posts the device-attest-01 response.
type challengeResponder struct {
	client     *http.Client
	key        crypto.Signer
	accountURL string
	nonceURL   string
	attester   Attester
	progress   func(string)
}

// respond computes the key authorization (RFC 8555 §8.1), asks the Attester
// for the attestation, and POSTs it as a JWS payload (draft §5).
func (r *challengeResponder) respond(ctx context.Context, chal *acme.Challenge) error {
	if chal.URI == "" {
		return errors.New("enroll: challenge has no url")
	}
	payload := []byte("{}")
	if r.attester != nil {
		r.progress("Attesting device key")
		thumb, err := acme.JWKThumbprint(r.key.Public())
		if err != nil {
			return fmt.Errorf("enroll: account key thumbprint: %w", err)
		}
		resp, err := r.attester.Attest(ctx, chal.Token+"."+thumb)
		if err != nil {
			return fmt.Errorf("enroll: attest: %w", err)
		}
		// attobj.ChallengeResponse is strings and one optional pointer: it
		// always encodes (errchkjson).
		payload, _ = json.Marshal(resp)
	}
	r.progress("Submitting device attestation")
	if err := postChallenge(ctx, r.client, r.key, r.accountURL, r.nonceURL, chal.URI, payload); err != nil {
		return fmt.Errorf("enroll: respond to challenge: %w", err)
	}
	return nil
}

// finalizeOrder submits the hardware-signed CSR and downloads the issued
// chain.
func finalizeOrder(
	ctx context.Context, cl *acme.Client, order *acme.Order, newCSR func() ([]byte, error), progress func(string),
) (*Result, error) {
	progress("Signing certificate request")
	csr, err := newCSR()
	if err != nil {
		return nil, fmt.Errorf("enroll: build csr: %w", err)
	}
	progress("Finalizing ACME order and downloading certificate")
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("enroll: finalize: %w", err)
	}
	if len(ders) == 0 {
		return nil, errors.New("enroll: empty certificate chain")
	}
	return &Result{DER: ders}, nil
}

func pemChain(ders [][]byte) []byte {
	out := make([]byte, 0, len(ders))
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}
