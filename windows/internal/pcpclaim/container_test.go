package pcpclaim_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/windows/internal/pcpclaim"
)

func genContainer() hegel.Generator[*pcpclaim.Container] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.Container {
		return &pcpclaim.Container{
			Version:         hegel.Draw(tc, hegel.Integers[uint32](0, math.MaxUint32)),
			Platform:        hegel.Draw(tc, genPlatform()),
			HeaderExtra:     hegel.Draw(tc, hegel.Binary(0, 16)),
			IdentityBinding: hegel.Draw(tc, genSection()),
			KeyAttestation:  hegel.Draw(tc, genSection()),
			Reserved:        hegel.Draw(tc, genSection()),
			Trailing:        hegel.Draw(tc, hegel.Binary(0, 32)),
		}
	})
}

func genPlatformClaim() hegel.Generator[*pcpclaim.PlatformClaim] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.PlatformClaim {
		return &pcpclaim.PlatformClaim{
			Version:   hegel.Draw(tc, hegel.Integers[uint32](0, math.MaxUint32)),
			HashAlg:   hegel.Draw(tc, hegel.Integers[uint32](0, math.MaxUint32)),
			Signature: hegel.Draw(tc, genSection()),
			Quote:     hegel.Draw(tc, genSection()),
			PCRValues: hegel.Draw(tc, genSection()),
			Trailing:  hegel.Draw(tc, hegel.Binary(0, 32)),
		}
	})
}

func genKeyBlob() hegel.Generator[*pcpclaim.KeyBlob] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.KeyBlob {
		return &pcpclaim.KeyBlob{
			PCPType:          hegel.Draw(tc, genPlatform()),
			Flags:            hegel.Draw(tc, hegel.Integers[uint32](0, math.MaxUint32)),
			PCRAlgID:         hegel.Draw(tc, hegel.Integers[uint16](0, math.MaxUint16)),
			HeaderExtra:      hegel.Draw(tc, hegel.Binary(0, 16)),
			Public:           hegel.Draw(tc, genSection()),
			Private:          hegel.Draw(tc, genSection()),
			MigrationPublic:  hegel.Draw(tc, genSection()),
			MigrationPrivate: hegel.Draw(tc, genSection()),
			PolicyDigestList: hegel.Draw(tc, genSection()),
			PCRBinding:       hegel.Draw(tc, genSection()),
			PCRDigest:        hegel.Draw(tc, genSection()),
			EncryptedSecret:  hegel.Draw(tc, genSection()),
			TPM12HostageBlob: hegel.Draw(tc, genSection()),
			Trailing:         hegel.Draw(tc, hegel.Binary(0, 32)),
		}
	})
}

func TestContainerRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genContainer())
		blob := in.Encode()
		if pcpclaim.Sniff(blob) != pcpclaim.KindContainer {
			ht.Fatalf("sniff = %v", pcpclaim.Sniff(blob))
		}
		out, err := pcpclaim.ParseContainer(blob)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(out.Encode(), blob) {
			ht.Fatal("re-encoding differs from the original blob")
		}
		if out.Version != in.Version || out.Platform != in.Platform ||
			!bytes.Equal(out.KeyAttestation, in.KeyAttestation) || !bytes.Equal(out.IdentityBinding, in.IdentityBinding) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
		if _, err := pcpclaim.ParseKeyAttestation(blob); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("key parser accepted a container: %v", err)
		}
	})
}

func TestPlatformClaimRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genPlatformClaim())
		blob := in.Encode()
		if pcpclaim.Sniff(blob) != pcpclaim.KindPlatformClaim {
			ht.Fatalf("sniff = %v", pcpclaim.Sniff(blob))
		}
		out, err := pcpclaim.ParsePlatformClaim(blob)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(out.Encode(), blob) || out.HashAlg != in.HashAlg || !bytes.Equal(out.Quote, in.Quote) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
	})
}

func TestKeyBlobRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genKeyBlob())
		blob := in.Encode()
		if pcpclaim.Sniff(blob) != pcpclaim.KindKeyBlob {
			ht.Fatalf("sniff = %v", pcpclaim.Sniff(blob))
		}
		out, err := pcpclaim.ParseKeyBlob(blob)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(out.Encode(), blob) || out.PCRAlgID != in.PCRAlgID || !bytes.Equal(out.Public, in.Public) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
	})
}

func TestPlatformClaimPCRs(t *testing.T) {
	p := &pcpclaim.PlatformClaim{HashAlg: uint32(pcpclaim.AlgSHA256), PCRValues: make([]byte, 24*32)}
	pcrs, err := p.PCRs()
	if err != nil || len(pcrs) != 24 || len(pcrs[0]) != 32 {
		t.Fatalf("PCRs: %v, %d", err, len(pcrs))
	}
	p.PCRValues = p.PCRValues[:33]
	if _, err := p.PCRs(); !errors.Is(err, pcpclaim.ErrMalformed) {
		t.Fatalf("ragged bank accepted: %v", err)
	}
	p.HashAlg = 0x12345678
	if _, err := p.PCRs(); !errors.Is(err, pcpclaim.ErrMalformed) {
		t.Fatalf("bad bank hash accepted: %v", err)
	}
}

func TestPCRSelectionSelected(t *testing.T) {
	sel := pcpclaim.PCRSelection{Hash: pcpclaim.AlgSHA256, Select: []byte{0x81, 0x00, 0x01}}
	got := sel.Selected()
	if len(got) != 3 || got[0] != 0 || got[1] != 7 || got[2] != 16 {
		t.Fatalf("selected %v", got)
	}
}

func FuzzParseContainer(f *testing.F) {
	f.Add((&pcpclaim.Container{Version: 1, Platform: 2, KeyAttestation: []byte{1}}).Encode())
	f.Add([]byte("KAST"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		c, err := pcpclaim.ParseContainer(blob)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(c.Encode(), blob) {
			t.Fatal("parse/encode is not the identity")
		}
	})
}

func FuzzParsePlatformClaim(f *testing.F) {
	f.Add((&pcpclaim.PlatformClaim{HashAlg: 0xb, Signature: []byte{1}, Quote: []byte{2}, PCRValues: []byte{3}}).Encode())
	f.Add([]byte("ALPT"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		p, err := pcpclaim.ParsePlatformClaim(blob)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(p.Encode(), blob) {
			t.Fatal("parse/encode is not the identity")
		}
		_, _ = p.PCRs()
	})
}

func FuzzParseKeyBlob(f *testing.F) {
	f.Add((&pcpclaim.KeyBlob{PCPType: 2, Public: []byte{0, 1, 2}}).Encode())
	f.Add([]byte("PCPM"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		k, err := pcpclaim.ParseKeyBlob(blob)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(k.Encode(), blob) {
			t.Fatal("parse/encode is not the identity")
		}
		_, _ = k.PublicArea()
	})
}

func FuzzParseAttest(f *testing.F) {
	f.Add([]byte{0xff, 0x54, 0x43, 0x47, 0x80, 0x17, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := pcpclaim.ParseAttest(b)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if _, err := a.Certify(); err != nil && !errors.Is(err, pcpclaim.ErrMalformed) {
			t.Fatalf("certify: non-sentinel error: %v", err)
		}
		if _, err := a.Quote(); err != nil && !errors.Is(err, pcpclaim.ErrMalformed) {
			t.Fatalf("quote: non-sentinel error: %v", err)
		}
	})
}

func FuzzParsePublic(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0xb, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0x14, 0, 4, 8, 0, 0, 0, 0, 0, 0, 1, 0xab})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, err := range []error{
			func() error { _, err := pcpclaim.ParseRSAPublic(b); return err }(),
			func() error { _, err := pcpclaim.ParseECCPublic(b); return err }(),
			func() error { _, err := pcpclaim.ObjectName(b); return err }(),
		} {
			if err != nil && !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
		}
	})
}
