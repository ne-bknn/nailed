package enroll

import (
	"context"
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/acme"
)

// Input is one enrollment run. The private key never appears here: the
// account key is a software signer, the hardware key only signs the CSR via
// the NewCSR callback.
type Input struct {
	// Directory is the tier's ACME directory URL (from the EAB response).
	Directory string
	// EAB is required — Phase 1 always creates a fresh account. Account
	// persistence for SSO-less renewal is the Phase 3 lifecycle work.
	EAB EAB
	// AccountKey signs the ACME JWS envelopes.
	AccountKey crypto.Signer
	// HardwareModuleID is the device identifier for the order
	// (hardware-module, draft-ietf-acme-device-attest §4).
	HardwareModuleID string
	// NewCSR returns a PKCS#10 DER signed by the hardware-resident key.
	NewCSR func() ([]byte, error)
}

// Result carries the issued certificate: leaf first, then the chain.
type Result struct {
	// DER certificates, leaf first.
	DER [][]byte
}

// LeafPEM returns the end-entity certificate, PEM-encoded.
func (r *Result) LeafPEM() []byte { return pemChain(r.DER[:1]) }

// ChainPEM returns the full chain (leaf included), PEM-encoded.
func (r *Result) ChainPEM() []byte { return pemChain(r.DER) }

// Enroll runs the tier-1 ACME flow (ra/PLAN.md §8): newAccount with EAB, an
// order for the hardware-module identifier, the device-attest-01 challenge,
// finalize with the hardware CSR, certificate download.
//
// PHASE 2 TODO: acme.Client.Accept posts an empty challenge response, which
// only satisfies the stub validator. Once attestation lands, replace Accept
// with a go-jose-signed POST carrying {"attObj": ...} where attToBeSigned is
// the key authorization (token ‖ account-key thumbprint).
func Enroll(ctx context.Context, in Input) (*Result, error) {
	if in.NewCSR == nil || in.AccountKey == nil {
		return nil, errors.New("enroll: NewCSR and AccountKey are required")
	}
	cl := &acme.Client{Key: in.AccountKey, DirectoryURL: in.Directory}

	if err := registerAccount(ctx, cl, in.EAB); err != nil {
		return nil, err
	}

	order, err := cl.AuthorizeOrder(ctx, []acme.AuthzID{
		{Type: "hardware-module", Value: in.HardwareModuleID},
	})
	if err != nil {
		return nil, fmt.Errorf("enroll: create order: %w", err)
	}

	if err := satisfyAuthorizations(ctx, cl, order); err != nil {
		return nil, err
	}

	return finalizeOrder(ctx, cl, order, in.NewCSR)
}

// registerAccount creates the ACME account bound to the minted EAB
// credential (ra/PLAN.md §8 step 3).
func registerAccount(ctx context.Context, cl *acme.Client, eab EAB) error {
	if _, err := cl.Register(ctx, &acme.Account{
		ExternalAccountBinding: &acme.ExternalAccountBinding{KID: eab.KeyID, Key: eab.HMACKey},
	}, acme.AcceptTOS); err != nil {
		return fmt.Errorf("enroll: register account: %w", err)
	}
	return nil
}

// satisfyAuthorizations drives every pending authorization on the order
// through the device-attest-01 challenge.
func satisfyAuthorizations(ctx context.Context, cl *acme.Client, order *acme.Order) error {
	for _, authzURL := range order.AuthzURLs {
		if err := satisfyAuthorization(ctx, cl, authzURL); err != nil {
			return err
		}
	}
	return nil
}

func satisfyAuthorization(ctx context.Context, cl *acme.Client, authzURL string) error {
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
	if _, err := cl.Accept(ctx, chal); err != nil {
		return fmt.Errorf("enroll: respond to challenge: %w", err)
	}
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

// finalizeOrder submits the hardware-signed CSR and downloads the issued
// chain.
func finalizeOrder(
	ctx context.Context, cl *acme.Client, order *acme.Order, newCSR func() ([]byte, error),
) (*Result, error) {
	csr, err := newCSR()
	if err != nil {
		return nil, fmt.Errorf("enroll: build csr: %w", err)
	}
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
