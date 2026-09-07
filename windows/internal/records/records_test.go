package records_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/windows/internal/records"
)

// Generators. Times stay inside the RFC 3339 year range JSON can encode and
// are normalized to UTC so that a decoded value compares equal.

const (
	minUnix = -62135596800 // 0001-01-01T00:00:00Z
	maxUnix = 253402300799 // 9999-12-31T23:59:59Z
)

func genTime() hegel.Generator[time.Time] {
	return hegel.Composite(func(tc hegel.TestCase) time.Time {
		sec := hegel.Draw(tc, hegel.Integers[int64](minUnix, maxUnix))
		nsec := hegel.Draw(tc, hegel.Integers[int64](0, 999_999_999))
		return time.Unix(sec, nsec).UTC()
	})
}

// genText excludes nothing: records must survive any string the RA or the
// user might put there, including empty ones where Validate allows it.
func genText(minSize int) hegel.Generator[string] { return hegel.Text().MinSize(minSize).MaxSize(64) }

func genAccount() hegel.Generator[records.Account] {
	return hegel.Composite(func(tc hegel.TestCase) records.Account {
		return records.Account{
			URL:       hegel.Draw(tc, genText(0)),
			Directory: hegel.Draw(tc, genText(1)),
			Tier:      hegel.Draw(tc, genText(1)),
			CreatedAt: hegel.Draw(tc, genTime()),
		}
	})
}

func genDevice() hegel.Generator[records.Device] {
	return hegel.Composite(func(tc hegel.TestCase) records.Device {
		return records.Device{
			HardwareModule: hegel.Draw(tc, genText(1)),
			DeviceID:       hegel.Draw(tc, genText(0)),
			RAURL:          hegel.Draw(tc, genText(0)),
			RegisteredAt:   hegel.Draw(tc, genTime()),
		}
	})
}

func genChain() hegel.Generator[[][]byte] {
	return hegel.Lists(hegel.Binary(0, 512)).MinSize(1).MaxSize(4)
}

func accountsEqual(a, b records.Account) bool {
	return a.URL == b.URL && a.Directory == b.Directory && a.Tier == b.Tier && a.CreatedAt.Equal(b.CreatedAt)
}

func devicesEqual(a, b records.Device) bool {
	return a.HardwareModule == b.HardwareModule && a.DeviceID == b.DeviceID &&
		a.RAURL == b.RAURL && a.RegisteredAt.Equal(b.RegisteredAt)
}

func chainsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// Codec round trips.

func TestAccountRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genAccount())
		data, err := records.EncodeAccount(in)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		out, err := records.DecodeAccount(data)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !accountsEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
	})
}

func TestDeviceRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genDevice())
		data, err := records.EncodeDevice(in)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		out, err := records.DecodeDevice(data)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !devicesEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
	})
}

func TestChainRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genChain())
		data, err := records.EncodeChain(in)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		out, err := records.DecodeChain(data)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !chainsEqual(in, out) {
			ht.Fatalf("round trip mismatch: %d in, %d out", len(in), len(out))
		}
	})
}

func TestAccountKeyRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			ht.Fatalf("generate: %v", err)
		}
		data, err := records.EncodeAccountKey(key)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		out, err := records.DecodeAccountKey(data)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !key.Equal(out) {
			ht.Fatal("decoded key differs")
		}
	}, hegel.WithTestCases(20))
}

// Rejection: syntactically invalid JSON, wrong shapes, missing fields.

func TestInvalidJSONRejected(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		data := hegel.Draw(ht, hegel.Binary(0, 256))
		ht.Assume(!json.Valid(data))
		if _, err := records.DecodeAccount(data); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("account: err = %v, want ErrInvalidRecord", err)
		}
		if _, err := records.DecodeDevice(data); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("device: err = %v, want ErrInvalidRecord", err)
		}
	}, hegel.SuppressHealthCheck(hegel.FilterTooMuch))
}

func TestWrongShapeRejected(t *testing.T) {
	// Valid JSON documents that are not an object with the right field types.
	shapes := []string{
		`[]`, `"x"`, `1`, `null`, `true`,
		`{"url": 5, "directory": "d", "tier": "t"}`,
		`{"directory": "d", "tier": "t", "created_at": "not a time"}`,
		`{"hardware_module": ["a"]}`,
		`{"directory": "d", "tier": "t"} {"more": 1}`,
	}
	for _, s := range shapes {
		if _, err := records.DecodeAccount([]byte(s)); !errors.Is(err, records.ErrInvalidRecord) {
			t.Errorf("account %s: err = %v, want ErrInvalidRecord", s, err)
		}
		if _, err := records.DecodeDevice([]byte(s)); !errors.Is(err, records.ErrInvalidRecord) {
			t.Errorf("device %s: err = %v, want ErrInvalidRecord", s, err)
		}
	}
}

func TestMissingRequiredFieldsRejected(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		a := hegel.Draw(ht, genAccount())
		if hegel.Draw(ht, hegel.Booleans()) {
			a.Directory = ""
		} else {
			a.Tier = ""
		}
		if _, err := records.EncodeAccount(a); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("encode incomplete account: err = %v", err)
		}
		d := hegel.Draw(ht, genDevice())
		d.HardwareModule = ""
		if _, err := records.EncodeDevice(d); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("encode incomplete device: err = %v", err)
		}
	})
}

func TestChainRejectsForeignBlocks(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		chain := hegel.Draw(ht, genChain())
		data, err := records.EncodeChain(chain)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			ht.Fatalf("generate: %v", err)
		}
		keyPEM, err := records.EncodeAccountKey(key)
		if err != nil {
			ht.Fatalf("encode key: %v", err)
		}
		mixed := append(append([]byte{}, data...), keyPEM...)
		if _, err := records.DecodeChain(mixed); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("chain with a key block: err = %v", err)
		}
		if _, err := records.DecodeChain(nil); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("empty chain: err = %v", err)
		}
		if _, err := records.DecodeAccountKey(data); !errors.Is(err, records.ErrInvalidRecord) {
			ht.Fatalf("certificate as key: err = %v", err)
		}
	}, hegel.WithTestCases(20))
}

// Path resolution precedence.

func TestResolvePrecedence(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		home := hegel.Draw(ht, hegel.Text().Alphabet("abc/").MaxSize(8))
		local := hegel.Draw(ht, hegel.Text().Alphabet("xyz/").MaxSize(8))
		fallbackBase := "fallback"
		fallback := func() (string, error) { return fallbackBase, nil }

		got, err := records.Resolve(records.Env{NailedHome: home, LocalAppData: local}, fallback)
		if err != nil {
			ht.Fatalf("resolve: %v", err)
		}
		var want string
		switch {
		case home != "":
			want = home
		case local != "":
			want = filepath.Join(local, records.DirName)
		default:
			want = filepath.Join(fallbackBase, records.DirName)
		}
		if got != want {
			ht.Fatalf("resolve(home=%q, local=%q) = %q, want %q", home, local, got, want)
		}
	})
}

func TestResolveFallbackError(t *testing.T) {
	boom := errors.New("no home")
	_, err := records.Resolve(records.Env{}, func() (string, error) { return "", boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped %v", err, boom)
	}
}

// Store: atomic write then read, and Clear.

func TestStoreWriteThenRead(t *testing.T) {
	base := t.TempDir()
	hegel.Test(t, func(ht *hegel.T) {
		dir := filepath.Join(base, hegel.Draw(ht, hegel.Text().Alphabet("abcdef").MinSize(1).MaxSize(8)))
		st, err := records.Open(dir)
		if err != nil {
			ht.Fatalf("open: %v", err)
		}
		if st.HasAccount() || st.HasDevice() || st.HasChain() {
			// A previous case may have used the same name; start clean.
			if err = st.Clear(); err != nil {
				ht.Fatalf("clear: %v", err)
			}
		}

		acc := hegel.Draw(ht, genAccount())
		dev := hegel.Draw(ht, genDevice())
		chain := hegel.Draw(ht, genChain())

		if err = st.WriteAccount(acc); err != nil {
			ht.Fatalf("write account: %v", err)
		}
		if err = st.WriteDevice(dev); err != nil {
			ht.Fatalf("write device: %v", err)
		}
		if err = st.WriteChain(chain); err != nil {
			ht.Fatalf("write chain: %v", err)
		}

		gotAcc, err := st.ReadAccount()
		if err != nil || !accountsEqual(acc, gotAcc) {
			ht.Fatalf("read account: %v (%+v)", err, gotAcc)
		}
		gotDev, err := st.ReadDevice()
		if err != nil || !devicesEqual(dev, gotDev) {
			ht.Fatalf("read device: %v (%+v)", err, gotDev)
		}
		gotChain, err := st.ReadChain()
		if err != nil || !chainsEqual(chain, gotChain) {
			ht.Fatalf("read chain: %v", err)
		}

		// No temp files linger after atomic writes.
		entries, err := os.ReadDir(dir)
		if err != nil {
			ht.Fatalf("readdir: %v", err)
		}
		for _, e := range entries {
			if e.Name()[0] == '.' {
				ht.Fatalf("temp file left behind: %s", e.Name())
			}
		}

		if err := st.Clear(); err != nil {
			ht.Fatalf("clear: %v", err)
		}
		if st.HasAccount() || st.HasDevice() || st.HasChain() || st.HasAccountKey() {
			ht.Fatal("records remain after Clear")
		}
		if _, err := st.ReadAccount(); !errors.Is(err, records.ErrNotFound) {
			ht.Fatalf("read after clear: err = %v, want ErrNotFound", err)
		}
	}, hegel.WithTestCases(25))
}

func TestStoreAccountKey(t *testing.T) {
	st, err := records.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err = st.ReadAccountKey(); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("missing key: err = %v, want ErrNotFound", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err = st.WriteAccountKey(key); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := st.ReadAccountKey()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !key.Equal(got) {
		t.Fatal("key differs after round trip")
	}
	// Overwrite is atomic and replaces the previous key.
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err = st.WriteAccountKey(key2); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	got, err = st.ReadAccountKey()
	if err != nil || !key2.Equal(got) {
		t.Fatalf("read after rewrite: %v", err)
	}
}
