package store_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/linux/internal/store"
)

// model is the in-memory picture of what the store must hold; nil means
// "absent".
type model struct {
	key, cert, ak []byte
	chain         [][]byte
	device        *store.Device
	account       *store.Account
	accountKey    *ecdsa.PrivateKey
}

// files is the set of file names the model implies on disk.
func (m *model) files() []string {
	var out []string
	if m.key != nil {
		out = append(out, "key.tss2.pem")
	}
	if m.cert != nil {
		out = append(out, "cert.pem")
	}
	if m.chain != nil {
		out = append(out, "chain.pem")
	}
	if m.ak != nil {
		out = append(out, "ak.tss2.pem")
	}
	if m.device != nil {
		out = append(out, "device.json")
	}
	if m.account != nil {
		out = append(out, "acme-account.json", "acme-account.key")
	}
	slices.Sort(out)
	return out
}

// storeMachine drives a real Store on disk against the model.
type storeMachine struct {
	tb  testing.TB
	st  *store.Store
	dir string
	m   model
}

func genBlob() hegel.Generator[[]byte] { return hegel.Binary(1, 200) }

func genText() hegel.Generator[string] { return hegel.Text().MinSize(1).MaxSize(40) }

func genTime() hegel.Generator[time.Time] {
	return hegel.Map(hegel.Integers[int64](0, 4_000_000_000), func(s int64) time.Time {
		return time.Unix(s, (s%1000)*1_000_000).UTC()
	})
}

func (sm *storeMachine) must(err error) {
	if err != nil {
		sm.tb.Fatalf("store: %v", err)
	}
}

func (sm *storeMachine) RuleWriteKey(tc hegel.TestCase) {
	b := hegel.Draw(tc, genBlob())
	sm.must(sm.st.WriteKey(b))
	sm.m.key = b
}

// RuleReplaceKey is a new identity: certificate, chain, AK and device go,
// the account stays (package doc of store).
func (sm *storeMachine) RuleReplaceKey(tc hegel.TestCase) {
	b := hegel.Draw(tc, genBlob())
	sm.must(sm.st.ReplaceKey(b))
	sm.m.key = b
	sm.m.cert, sm.m.chain, sm.m.ak, sm.m.device = nil, nil, nil, nil
}

func (sm *storeMachine) RuleDeleteKey(_ hegel.TestCase) {
	sm.must(sm.st.DeleteKey())
	sm.m.key = nil
}

func (sm *storeMachine) RuleWriteCert(tc hegel.TestCase) {
	b := hegel.Draw(tc, genBlob())
	sm.must(sm.st.WriteCert(b))
	sm.m.cert = b
}

func (sm *storeMachine) RuleDeleteCert(_ hegel.TestCase) {
	sm.must(sm.st.DeleteCert())
	sm.m.cert = nil
}

func (sm *storeMachine) RuleWriteChain(tc hegel.TestCase) {
	chain := hegel.Draw(tc, hegel.Lists(genBlob()).MinSize(1).MaxSize(4))
	sm.must(sm.st.WriteChain(chain))
	sm.m.chain = chain
}

func (sm *storeMachine) RuleDeleteChain(_ hegel.TestCase) {
	sm.must(sm.st.DeleteChain())
	sm.m.chain = nil
}

func (sm *storeMachine) RuleWriteAK(tc hegel.TestCase) {
	b := hegel.Draw(tc, genBlob())
	sm.must(sm.st.WriteAK(b))
	sm.m.ak = b
}

func (sm *storeMachine) RuleDeleteAK(_ hegel.TestCase) {
	sm.must(sm.st.DeleteAK())
	sm.m.ak = nil
}

func (sm *storeMachine) RuleWriteDevice(tc hegel.TestCase) {
	d := store.Device{
		HardwareModule: hegel.Draw(tc, genText()),
		DeviceID:       hegel.Draw(tc, genText()),
		RAURL:          hegel.Draw(tc, genText()),
		RegisteredAt:   hegel.Draw(tc, genTime()),
	}
	sm.must(sm.st.WriteDevice(d))
	sm.m.device = &d
}

func (sm *storeMachine) RuleDeleteDevice(_ hegel.TestCase) {
	sm.must(sm.st.DeleteDevice())
	sm.m.device = nil
}

func (sm *storeMachine) RuleWriteAccount(tc hegel.TestCase) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sm.must(err)
	a := store.Account{
		URL:       hegel.Draw(tc, genText()),
		Directory: hegel.Draw(tc, genText()),
		Tier:      hegel.Draw(tc, genText()),
		CreatedAt: hegel.Draw(tc, genTime()),
	}
	sm.must(sm.st.WriteAccount(a, key))
	sm.m.account, sm.m.accountKey = &a, key
}

func (sm *storeMachine) RuleDeleteAccount(_ hegel.TestCase) {
	sm.must(sm.st.DeleteAccount())
	sm.m.account, sm.m.accountKey = nil, nil
}

func (sm *storeMachine) RuleDeleteAll(_ hegel.TestCase) {
	sm.must(sm.st.DeleteAll())
	sm.m = model{}
}

// RuleReopen reopens the directory: nothing is cached in memory.
func (sm *storeMachine) RuleReopen(_ hegel.TestCase) {
	st, err := store.Open(sm.dir)
	sm.must(err)
	sm.st = st
}

// InvariantDiskMatchesModel: the file set on disk is exactly what the model
// implies (no leftovers, no temp files), and every record reads back equal.
func (sm *storeMachine) InvariantDiskMatchesModel(_ hegel.TestCase) {
	entries, err := os.ReadDir(sm.dir)
	sm.must(err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	if want := sm.m.files(); !slices.Equal(names, want) {
		sm.tb.Fatalf("files on disk %v, model %v", names, want)
	}
	sm.checkKeyCertChain()
	sm.checkAKDeviceAccount()
}

func (sm *storeMachine) checkKeyCertChain() {
	if sm.st.HasKey() != (sm.m.key != nil) {
		sm.tb.Fatal("HasKey disagrees with model")
	}
	if sm.m.key != nil {
		got, err := sm.st.ReadKey()
		sm.must(err)
		if !bytes.Equal(got, sm.m.key) {
			sm.tb.Fatal("key differs")
		}
	}
	if sm.st.HasCert() != (sm.m.cert != nil) {
		sm.tb.Fatal("HasCert disagrees with model")
	}
	if sm.m.cert != nil {
		got, err := sm.st.ReadCert()
		sm.must(err)
		if !bytes.Equal(got, sm.m.cert) {
			sm.tb.Fatal("cert differs")
		}
	}
	if sm.st.HasChain() != (sm.m.chain != nil) {
		sm.tb.Fatal("HasChain disagrees with model")
	}
	if sm.m.chain != nil {
		got, err := sm.st.ReadChain()
		sm.must(err)
		if !slices.EqualFunc(got, sm.m.chain, bytes.Equal) {
			sm.tb.Fatal("chain differs")
		}
	}
}

func (sm *storeMachine) checkAKDeviceAccount() {
	if sm.st.HasAK() != (sm.m.ak != nil) {
		sm.tb.Fatal("HasAK disagrees with model")
	}
	if sm.m.ak != nil {
		got, err := sm.st.ReadAK()
		sm.must(err)
		if !bytes.Equal(got, sm.m.ak) {
			sm.tb.Fatal("ak differs")
		}
	}
	if sm.st.HasDevice() != (sm.m.device != nil) {
		sm.tb.Fatal("HasDevice disagrees with model")
	}
	if sm.m.device != nil {
		got, err := sm.st.ReadDevice()
		sm.must(err)
		want := *sm.m.device
		if got.HardwareModule != want.HardwareModule || got.DeviceID != want.DeviceID ||
			got.RAURL != want.RAURL || !got.RegisteredAt.Equal(want.RegisteredAt) {
			sm.tb.Fatalf("device %+v != %+v", got, want)
		}
	}
	if sm.st.HasAccount() != (sm.m.account != nil) {
		sm.tb.Fatal("HasAccount disagrees with model")
	}
	if sm.m.account != nil {
		got, key, err := sm.st.ReadAccount()
		sm.must(err)
		want := *sm.m.account
		if got.URL != want.URL || got.Directory != want.Directory || got.Tier != want.Tier ||
			!got.CreatedAt.Equal(want.CreatedAt) {
			sm.tb.Fatalf("account %+v != %+v", got, want)
		}
		if !key.Public().(*ecdsa.PublicKey).Equal(&sm.m.accountKey.PublicKey) {
			sm.tb.Fatal("account key differs")
		}
	}
}

func TestStoreModel(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		dir := t.TempDir()
		st, err := store.Open(dir)
		if err != nil {
			ht.Fatal(err)
		}
		sm := &storeMachine{tb: ht, st: st, dir: dir}
		hegel.RunStateful(ht, sm)
	}, hegel.WithTestCases(40), hegel.WithStatefulStepCount(30))
}

func TestStoreDefaults(t *testing.T) {
	t.Setenv("NAILED_HOME", "/tmp/nailed-home-test")
	if h, _ := store.DefaultHome(); h != "/tmp/nailed-home-test" {
		t.Fatalf("DefaultHome = %q", h)
	}
	t.Setenv("NAILED_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")
	if h, _ := store.DefaultHome(); h != "/tmp/xdg/nailed" {
		t.Fatalf("DefaultHome = %q", h)
	}
	if got := store.Files(); len(got) != 7 || !slices.Contains(got, "acme-account.key") {
		t.Fatalf("Files = %v", got)
	}
}

func TestStoreRejectsBadRecords(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.WriteChain(nil); err == nil {
		t.Fatal("empty chain accepted")
	}
	if err = os.WriteFile(dir+"/cert.pem", []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ReadCert(); err == nil {
		t.Fatal("non-PEM cert read")
	}
	if err = os.WriteFile(dir+"/device.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ReadDevice(); err == nil || !strings.Contains(err.Error(), "device.json") {
		t.Fatalf("truncated device.json: err = %v", err)
	}
	if err = os.WriteFile(dir+"/acme-account.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st.HasAccount() {
		t.Fatal("record without key counts as an account")
	}
	if _, _, err = st.ReadAccount(); err == nil {
		t.Fatal("account without key read")
	}
	// Key file permissions are private.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err = st.WriteAccount(store.Account{URL: "u"}, key); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir + "/acme-account.key")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("account key mode %v, want 0600", info.Mode().Perm())
	}
}
