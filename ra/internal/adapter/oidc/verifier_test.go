package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestVerifiedProfileClaims(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{inner: gooidc.NewVerifier("https://id.example", &gooidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &gooidc.Config{ClientID: "client", SupportedSigningAlgs: []string{"ES256"}})}
	raw, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": "https://id.example", "sub": "opaque-uuid", "aud": "client", "exp": time.Now().Add(time.Hour).Unix(),
		"name": "Alice Smith", "preferred_username": "asmith", "email": "alice@example.com", "email_verified": true,
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "opaque-uuid" || got.DisplayName != "Alice Smith" || got.Username != "asmith" || got.Email != "alice@example.com" || !got.EmailVerified {
		t.Fatalf("claims=%+v", got)
	}
	if _, err := verifier.Verify(t.Context(), raw+"broken"); err == nil {
		t.Fatal("invalid signature accepted")
	}
}
