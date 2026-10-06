package service_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

type profileIdentityVerifier struct {
	identity domain.Identity
	err      error
}

func (v profileIdentityVerifier) Verify(context.Context, string) (domain.Identity, error) {
	return v.identity, v.err
}

type profilePublisher struct {
	port.Management
	got []domain.Identity
	err error
}

func (p *profilePublisher) UpdateProfile(_ context.Context, i domain.Identity) error {
	p.got = append(p.got, i)
	return p.err
}

func TestProfilePublicationRequiresVerifiedIdentity(t *testing.T) {
	identity := domain.Identity{Subject: "opaque", DisplayName: "Alice", Email: "alice@example.com", Username: "alice", EmailVerified: true}
	remote := &profilePublisher{err: errors.New("offline")}
	verifier := service.ProfileVerifier{Verifier: profileIdentityVerifier{identity: identity}, Management: remote}
	got, err := verifier.Verify(t.Context(), "token")
	if err != nil || !reflect.DeepEqual(got, identity) || len(remote.got) != 1 || !reflect.DeepEqual(remote.got[0], identity) {
		t.Fatalf("verified identity lost on profile outage: %+v %v", got, err)
	}
	verifier.Verifier = profileIdentityVerifier{identity: identity, err: errors.New("invalid signature")}
	if _, err := verifier.Verify(t.Context(), "forged"); err == nil {
		t.Fatal("invalid token accepted")
	}
	if len(remote.got) != 1 {
		t.Fatal("unverified profile published")
	}
}
