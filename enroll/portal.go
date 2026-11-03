package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// PortalConfig is what the RA advertises at /portal/config.
type PortalConfig struct {
	ControlURL string `json:"control_url"`
	GatewayID  string `json:"gateway_id"`
	RAID       string `json:"ra_id"`
	Issuer     string `json:"issuer"`
	ClientID   string `json:"client_id"`
}

// EAB is a minted external-account-binding credential plus the tier's ACME
// directory. The HMAC key crosses the wire exactly once.
type EAB struct {
	KeyID     string
	HMACKey   []byte
	Directory string
}

// FetchPortalConfig bootstraps the login flow from the RA URL alone.
func FetchPortalConfig(ctx context.Context, client *http.Client, raURL string) (PortalConfig, error) {
	endpoint := strings.TrimSuffix(raURL, "/") + "/portal/config"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return PortalConfig{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return PortalConfig{}, fmt.Errorf("enroll: portal config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return PortalConfig{}, fmt.Errorf("enroll: portal config: HTTP %d", resp.StatusCode)
	}
	var cfg PortalConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&cfg); err != nil {
		return PortalConfig{}, fmt.Errorf("enroll: portal config: %w", err)
	}
	if cfg.ControlURL == "" && (cfg.Issuer == "" || cfg.ClientID == "") {
		return PortalConfig{}, fmt.Errorf("enroll: portal config incomplete: %+v", cfg)
	}
	return cfg, nil
}

// MintEAB exchanges the ID token for a single-use EAB credential
// (ra/PLAN.md §8 step 2).
func MintEAB(ctx context.Context, client *http.Client, raURL, idToken, tier string) (EAB, error) {
	// map[string]string always encodes; the error is impossible (errchkjson).
	body, _ := json.Marshal(map[string]string{"tier": tier})
	endpoint := strings.TrimSuffix(raURL, "/") + "/portal/eab"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return EAB{}, err
	}
	req.Header.Set("Authorization", portalAuthorization(idToken))
	req.Header.Set("Content-Type", "application/json")

	secure := *client
	secure.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := secure.Do(req)
	if err != nil {
		return EAB{}, fmt.Errorf("enroll: mint eab: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return EAB{}, fmt.Errorf("enroll: mint eab: HTTP %d: %s", resp.StatusCode, raw)
	}
	var out struct {
		KeyID     string `json:"key_id"`
		HMACKey   string `json:"hmac_key"`
		Directory string `json:"directory"`
	}
	err = json.Unmarshal(raw, &out)
	if err != nil {
		return EAB{}, fmt.Errorf("enroll: mint eab: %w", err)
	}
	key, err := base64.RawURLEncoding.DecodeString(out.HMACKey)
	if err != nil {
		return EAB{}, fmt.Errorf("enroll: mint eab: hmac_key: %w", err)
	}
	if out.KeyID == "" || len(key) == 0 || out.Directory == "" {
		return EAB{}, errors.New("enroll: mint eab: incomplete response")
	}
	return EAB{KeyID: out.KeyID, HMACKey: key, Directory: out.Directory}, nil
}
