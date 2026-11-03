// Package service holds the RA's use cases (PLAN.md §4). Services depend on
// ports and domain only; adapters and controllers stay outside.
package service

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/rnd"
)

// AccountBinding mints EAB credentials after SSO and binds ACME accounts to
// identities at newAccount (PLAN.md §4, §8).
type AccountBinding struct {
	Authority port.EnrollmentAuthority
	EABs      port.EABRepo
	Accounts  port.AccountRepo
	// EABTTL bounds the SSO→enrollment window (short-lived, PLAN.md §9).
	EABTTL time.Duration
	Now    func() time.Time
}

// ErrEABInvalid covers every EAB rejection; callers map it to the ACME
// problem type without leaking which check failed.
var ErrEABInvalid = errors.New("external account binding invalid")

// MintEAB issues a single-use EAB credential scoped to subject + tier.
func (s *AccountBinding) MintEAB(
	ctx context.Context, identity domain.Identity, tier domain.Tier,
) (domain.EABCredential, error) {
	if !identity.Valid() {
		return domain.EABCredential{}, errors.New("mint eab: identity without subject")
	}
	if !tier.Valid() {
		return domain.EABCredential{}, domain.ErrTierMismatch
	}
	keyID, err := rnd.Token()
	if err != nil {
		return domain.EABCredential{}, err
	}
	hmacKey, err := rnd.Bytes(32)
	if err != nil {
		return domain.EABCredential{}, err
	}
	cred := domain.EABCredential{
		KeyID:     keyID,
		HMACKey:   hmacKey,
		Subject:   identity.Subject,
		Tier:      tier,
		ExpiresAt: s.Now().Add(s.EABTTL),
	}
	if err := s.EABs.Create(ctx, cred); err != nil {
		return domain.EABCredential{}, err
	}
	return cred, nil
}

// BindAccount validates the EAB JWS presented at newAccount (RFC 8555 §7.3.4)
// and creates the account bound to the credential's identity and tier,
// reporting created=true. If the account key is already registered, the
// existing account is returned with created=false and the EAB stays
// unconsumed.
//
// The eabRaw argument is the inner JWS from the newAccount payload; accountKey
// is the outer (account) key; url is the newAccount URL both JWS "url" headers
// must match.
func (s *AccountBinding) BindAccount(
	ctx context.Context, accountKey jose.JSONWebKey, eabRaw []byte, url string,
) (domain.Account, bool, error) {
	thumbprint, err := keyThumbprint(accountKey)
	if err != nil {
		return domain.Account{}, false, err
	}

	existing, err := s.Accounts.GetByThumbprint(ctx, thumbprint)
	if err == nil {
		if s.Authority != nil {
			if err = s.Authority.AuthorizeAccount(ctx, existing.Subject, thumbprint, true); err != nil {
				return domain.Account{}, false, err
			}
		}
		return existing, false, nil
	}
	var notFound port.NotFoundError
	if !errors.As(err, &notFound) {
		return domain.Account{}, false, err
	}

	cred, err := s.verifyEAB(ctx, accountKey, eabRaw, url)
	if err != nil {
		return domain.Account{}, false, err
	}
	if err = cred.Usable(s.Now()); err != nil {
		return domain.Account{}, false, fmt.Errorf("%w: %w", ErrEABInvalid, err)
	}
	if s.Authority != nil {
		if err = s.Authority.AuthorizeAccount(ctx, cred.Subject, thumbprint, false); err != nil {
			return domain.Account{}, false, err
		}
	}
	consumed, err := s.EABs.Consume(ctx, cred.KeyID)
	if err != nil {
		return domain.Account{}, false, err
	}
	if !consumed {
		return domain.Account{}, false, fmt.Errorf("%w: already consumed", ErrEABInvalid)
	}

	id, err := rnd.Token()
	if err != nil {
		return domain.Account{}, false, err
	}
	acc := domain.Account{
		ID:         id,
		PublicKey:  accountKey.Key,
		Thumbprint: thumbprint,
		Subject:    cred.Subject,
		Tier:       cred.Tier,
		Status:     domain.AccountValid,
		CreatedAt:  s.Now(),
	}
	if err := s.Accounts.Create(ctx, acc); err != nil {
		return domain.Account{}, false, err
	}
	return acc, true, nil
}

// verifyEAB checks the inner JWS: HS256 with a known key id, MAC valid, url
// matching the outer request, and payload equal to the account key.
func (s *AccountBinding) verifyEAB(
	ctx context.Context, accountKey jose.JSONWebKey, eabRaw []byte, url string,
) (domain.EABCredential, error) {
	jws, err := jose.ParseSigned(string(eabRaw), []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		return domain.EABCredential{}, fmt.Errorf("%w: %w", ErrEABInvalid, err)
	}
	if len(jws.Signatures) != 1 {
		return domain.EABCredential{}, fmt.Errorf("%w: want exactly one signature", ErrEABInvalid)
	}
	protected := jws.Signatures[0].Protected
	if protected.KeyID == "" {
		return domain.EABCredential{}, fmt.Errorf("%w: no kid", ErrEABInvalid)
	}
	if eabURL, ok := protected.ExtraHeaders["url"].(string); !ok || eabURL != url {
		return domain.EABCredential{}, fmt.Errorf("%w: url mismatch", ErrEABInvalid)
	}

	cred, err := s.EABs.Get(ctx, protected.KeyID)
	if err != nil {
		var notFound port.NotFoundError
		if errors.As(err, &notFound) {
			return domain.EABCredential{}, fmt.Errorf("%w: unknown kid", ErrEABInvalid)
		}
		return domain.EABCredential{}, err
	}

	payload, err := jws.Verify(cred.HMACKey)
	if err != nil {
		return domain.EABCredential{}, fmt.Errorf("%w: bad mac", ErrEABInvalid)
	}

	// The EAB payload must be the account key itself (RFC 8555 §7.3.4) —
	// compare by thumbprint, not bytes.
	var payloadKey jose.JSONWebKey
	if err = payloadKey.UnmarshalJSON(payload); err != nil {
		return domain.EABCredential{}, fmt.Errorf("%w: payload is not a jwk", ErrEABInvalid)
	}
	outer, err := keyThumbprint(accountKey)
	if err != nil {
		return domain.EABCredential{}, err
	}
	inner, err := keyThumbprint(payloadKey)
	if err != nil {
		return domain.EABCredential{}, fmt.Errorf("%w: %w", ErrEABInvalid, err)
	}
	if inner != outer {
		return domain.EABCredential{}, fmt.Errorf("%w: bound key differs from account key", ErrEABInvalid)
	}
	return cred, nil
}

// keyThumbprint is the RFC 7638 SHA-256 JWK thumbprint, base64url.
func keyThumbprint(key jose.JSONWebKey) (string, error) {
	tp, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}
