package service_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// The valid fixture is accepted with every binding set and the leaf's SPKI
// as the attested key.
func TestTPMValidFixtureAccepted(t *testing.T) {
	f := loadTPMFixture(t)
	v := f.validator(f.registeredDevice("alice"))
	acc, ch, authz := f.inputs()

	res, err := v.Validate(t.Context(), acc, ch, authz, tpmPayload(t, f.statement()))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !res.Trusted() {
		t.Errorf("result not trusted: %+v", res)
	}
	if !bytes.Equal(res.AttestedPub, f.leafSPKI) {
		t.Error("AttestedPub != leaf SPKI")
	}
	if res.HardwareIdentity != f.serial || res.DeviceID != "dev-1" || res.Format != domain.AttestTPM {
		t.Errorf("identity/device/format = %q/%q/%q", res.HardwareIdentity, res.DeviceID, res.Format)
	}
}

// Flipping any single bit of certInfo, sig or pubArea is rejected.
func TestTPMBitFlipRejected(t *testing.T) {
	f := loadTPMFixture(t)
	v := f.validator(f.registeredDevice("alice"))
	acc, ch, authz := f.inputs()
	ctx := t.Context()

	hegel.Test(t, func(ht *hegel.T) {
		st := f.statement()
		field := hegel.Draw(ht, hegel.SampledFrom([]string{"certInfo", "sig", "pubArea"}))
		var target *[]byte
		switch field {
		case "certInfo":
			target = &st.CertInfo
		case "sig":
			target = &st.Sig
		default:
			target = &st.PubArea
		}
		bit := hegel.Draw(ht, hegel.Integers(0, len(*target)*8-1))
		mutated := slices.Clone(*target)
		mutated[bit/8] ^= 1 << (bit % 8)
		*target = mutated

		_, err := v.Validate(ctx, acc, ch, authz, tpmPayload(ht, st))
		if !errors.Is(err, service.ErrBadAttestation) {
			ht.Fatalf("%s bit %d flipped: err = %v, want ErrBadAttestation", field, bit, err)
		}
	})
}

// Any key authorization other than the certified one is rejected: the
// attestation is bound to exactly one challenge and account.
func TestTPMWrongKeyAuthorizationRejected(t *testing.T) {
	f := loadTPMFixture(t)
	v := f.validator(f.registeredDevice("alice"))
	acc, ch, authz := f.inputs()
	ctx := t.Context()
	payload := tpmPayload(t, f.statement())

	hegel.Test(t, func(ht *hegel.T) {
		other := hegel.Draw(ht, hegel.OneOf(
			hegel.Text().MaxSize(120),
			hegel.FromRegex(`[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, true),
		))
		ht.Assume(other != f.keyAuth)
		ch.KeyAuthorization = other
		_, err := v.Validate(ctx, acc, ch, authz, payload)
		if !errors.Is(err, service.ErrBadAttestation) {
			ht.Fatalf("key authorization %q: err = %v, want ErrBadAttestation", other, err)
		}
	})
}

// An identifier naming an unregistered AK (registry path, no x5c) is
// rejected, as is one with a foreign hwType.
func TestTPMUnregisteredIdentifierRejected(t *testing.T) {
	f := loadTPMFixture(t)
	v := f.validator(f.registeredDevice("alice"))
	acc, ch, authz := f.inputs()
	ctx := t.Context()
	payload := tpmPayload(t, f.statement())

	hegel.Test(t, func(ht *hegel.T) {
		serial := hegel.Draw(ht, hegel.OneOf(
			hegel.FromRegex(`[0-9a-f]{64}`, true),
			hegel.Just(f.serial),
		))
		hwType := hegel.Draw(ht, hegel.SampledFrom([]string{attobj.OIDTPM, attobj.OIDAppAttest, "1.2.3"}))
		ht.Assume(serial != f.serial || hwType != attobj.OIDTPM)
		authz.Identifier.Value = attobj.HardwareModule{Serial: serial, HWType: hwType}.String()
		_, err := v.Validate(ctx, acc, ch, authz, payload)
		if !errors.Is(err, service.ErrBadAttestation) {
			ht.Fatalf("identifier %q: err = %v, want ErrBadAttestation", authz.Identifier.Value, err)
		}
	})
}

func TestTPMRejections(t *testing.T) {
	f := loadTPMFixture(t)
	acc, ch, authz := f.inputs()
	ctx := t.Context()

	t.Run("no device registered", func(t *testing.T) {
		_, err := f.validator().Validate(ctx, acc, ch, authz, tpmPayload(t, f.statement()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("device owned by another subject", func(t *testing.T) {
		v := f.validator(f.registeredDevice("bob"))
		_, err := v.Validate(ctx, acc, ch, authz, tpmPayload(t, f.statement()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("restricted key as leaf", func(t *testing.T) {
		// The AK certifying itself: attributes carry restricted.
		certInfo, sig, err := f.dev.CertifyKey(f.dev.AK, attobj.KeyAuthorizationHash(f.keyAuth))
		if err != nil {
			t.Fatal(err)
		}
		st := f.statement()
		st.CertInfo, st.Sig, st.PubArea = certInfo, sig, f.dev.AK.PubArea
		_, err = f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, tpmPayload(t, st))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("rs256 alg with an ecc ak", func(t *testing.T) {
		st := f.statement()
		st.Alg = attobj.AlgRS256
		_, err := f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, tpmPayload(t, st))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("keyBinding on tpm", func(t *testing.T) {
		attObj, err := attobj.EncodeTPM(f.statement())
		if err != nil {
			t.Fatal(err)
		}
		body := `{"attObj":"` + b64(attObj) + `","keyBinding":{"spki":"AQID","assertion":"AQID"}}`
		_, err = f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, []byte(body))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("permanent-identifier authorization", func(t *testing.T) {
		pi := authz
		pi.Identifier = domain.Identifier{Type: domain.IdentifierPermanent, Value: "serial-1"}
		_, err := f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, pi, tpmPayload(t, f.statement()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("trailing bytes on pubArea", func(t *testing.T) {
		st := f.statement()
		st.PubArea = append(slices.Clone(st.PubArea), 0)
		_, err := f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, tpmPayload(t, st))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
}

// The x5c path: the AK certificate chain is the authority.
func TestTPMX5cPath(t *testing.T) {
	f := loadTPMFixture(t)
	acc, ch, authz := f.inputs()
	ctx := t.Context()
	withChain := func() *attobj.TPMStatement {
		st := f.statement()
		st.X5c = [][]byte{f.akCert}
		return st
	}

	t.Run("registered device with matching ak", func(t *testing.T) {
		res, err := f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, tpmPayload(t, withChain()))
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if res.DeviceID != "dev-1" || !bytes.Equal(res.AttestedPub, f.leafSPKI) {
			t.Errorf("result %+v", res)
		}
	})
	t.Run("no device: serial is the ak spki hash", func(t *testing.T) {
		akPub, err := f.dev.AK.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(spkiOf(t, akPub))
		a := authz
		a.Identifier.Value = attobj.HardwareModule{Serial: hex.EncodeToString(sum[:]), HWType: attobj.OIDTPM}.String()
		res, err := f.validator().Validate(ctx, acc, ch, a, tpmPayload(t, withChain()))
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if res.DeviceID != "" || !res.Trusted() {
			t.Errorf("result %+v", res)
		}
	})
	t.Run("no device: contract serial does not match a chain", func(t *testing.T) {
		_, err := f.validator().Validate(ctx, acc, ch, authz, tpmPayload(t, withChain()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("registered device with a different ak", func(t *testing.T) {
		dev := f.registeredDevice("alice")
		dev.AKPub = f.dev.Leaf.PubArea // a key that is not the chain's
		_, err := f.validator(dev).Validate(ctx, acc, ch, authz, tpmPayload(t, withChain()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("chain to an unknown root", func(t *testing.T) {
		v := f.validator(f.registeredDevice("alice"))
		v.Trust = &fakeTrust{tpm: f.trust.tpm} // no AK roots
		_, err := v.Validate(ctx, acc, ch, authz, tpmPayload(t, withChain()))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("ek certificate is not an ak certificate", func(t *testing.T) {
		st := f.statement()
		st.X5c = [][]byte{f.ekCert}
		_, err := f.validator(f.registeredDevice("alice")).Validate(ctx, acc, ch, authz, tpmPayload(t, st))
		if !errors.Is(err, service.ErrBadAttestation) {
			t.Fatalf("err = %v", err)
		}
	})
}

// Every rejection path returns an error; none may panic. The corpus starts
// from the valid payload so mutations stay close to the accepted shape.
func FuzzValidateTPMPayload(f *testing.F) {
	fx := loadTPMFixture(f)
	v := fx.validator(fx.registeredDevice("alice"))
	acc, ch, authz := fx.inputs()
	f.Add(tpmPayload(f, fx.statement()))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"attObj":"AA"}`))
	f.Add([]byte(`{"attObj":"o2NmbXRjdHBtZ2F0dFN0bXSg"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := v.Validate(t.Context(), acc, ch, authz, data)
		if err == nil && !bytes.Equal(res.AttestedPub, fx.leafSPKI) {
			t.Fatalf("accepted payload attests %x", res.AttestedPub)
		}
	})
}
