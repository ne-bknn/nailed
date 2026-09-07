package truststore_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ne-bknn/nailed/ra/internal/adapter/truststore"
	"github.com/ne-bknn/nailed/ra/internal/testutil/fakeapple"
	"github.com/ne-bknn/nailed/ra/internal/testutil/tpmsim"
)

func TestLoad(t *testing.T) {
	t.Run("embedded apple root, empty tpm and ak pools", func(t *testing.T) {
		s, err := truststore.Load(truststore.Config{})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if len(s.AppleRoot().Subjects()) != 1 { //nolint:staticcheck // Subjects is the only pool inspection API
			t.Error("embedded apple root not loaded")
		}
		if s.TPMRoots() == nil || s.AKRoots() == nil {
			t.Error("nil pool")
		}
	})

	vendorA, err := tpmsim.NewVendorCA("Vendor A")
	if err != nil {
		t.Fatal(err)
	}
	vendorB, err := tpmsim.NewVendorCA("Vendor B")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.pem"), vendorA.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.pem"), vendorB.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(bundle, append(vendorA.PEM(), vendorB.PEM()...), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("directory and bundle", func(t *testing.T) {
		for _, path := range []string{dir, bundle} {
			s, err := truststore.Load(truststore.Config{TPMRoots: path, AKRoots: path})
			if err != nil {
				t.Fatalf("Load(%s): %v", path, err)
			}
			if n := len(s.TPMRoots().Subjects()); n != 2 { //nolint:staticcheck // see above
				t.Errorf("%s: %d tpm roots, want 2", path, n)
			}
		}
	})

	t.Run("apple override", func(t *testing.T) {
		ca, err := fakeapple.NewCA()
		if err != nil {
			t.Fatal(err)
		}
		apple := filepath.Join(t.TempDir(), "apple.pem")
		if err := os.WriteFile(apple, ca.RootPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := truststore.Load(truststore.Config{AppleRoot: apple}); err != nil {
			t.Errorf("Load with synthetic apple root: %v", err)
		}
		// A root with the wrong name is refused.
		if _, err := truststore.Load(truststore.Config{AppleRoot: bundle}); err == nil {
			t.Error("Load accepted a non-Apple root as the App Attest root")
		}
	})

	t.Run("errors", func(t *testing.T) {
		empty := t.TempDir()
		for _, cfg := range []truststore.Config{
			{TPMRoots: filepath.Join(dir, "missing.pem")},
			{TPMRoots: empty},
			{TPMRoots: filepath.Join(dir, "README")},
			{AppleRoot: filepath.Join(dir, "README")},
		} {
			if _, err := truststore.Load(cfg); err == nil {
				t.Errorf("Load(%+v) succeeded, want error", cfg)
			}
		}
	})
}
