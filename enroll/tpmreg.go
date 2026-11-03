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
	"time"
)

// TPM device registration against the RA portal (docs/ATTESTATION.md §3):
// the RA acts as privacy CA, proving via TPM2 credential activation that the
// AK lives on the same TPM as the vendor-certified EK, then registers the AK
// under the hardware-module serial. Both calls carry the OIDC ID token.

// RegisterRequest is the body of POST /portal/devices/tpm/register.
type RegisterRequest struct {
	// Platform is "linux" or "windows".
	Platform string
	// EKCert is the DER EK certificate read from NV.
	EKCert []byte
	// AKPub is the AK's TPMT_PUBLIC (no size prefix).
	AKPub []byte
}

// RegisterResponse is the RA's credential-activation challenge.
type RegisterResponse struct {
	RegistrationID string
	// CredentialBlob is a TPM2B_ID_OBJECT and EncryptedSecret a
	// TPM2B_ENCRYPTED_SECRET, both with their 2-byte size prefix, exactly as
	// go-tpm's credactivation.Generate returns them.
	CredentialBlob  []byte
	EncryptedSecret []byte
	Expires         time.Time
}

// ActivateResponse is the registered device.
type ActivateResponse struct {
	DeviceID string
	// HardwareModule is the order identifier value the RA registered:
	// "<serial>/1.3.6.1.4.1.64266.2.1".
	HardwareModule string
}

// PortalError is a non-2xx answer from the RA portal carrying its "error"
// field (untrusted_ek, activation_failed, ...).
type PortalError struct {
	Status int
	Code   string
	Body   string
}

func (e *PortalError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("enroll: portal: HTTP %d: %s", e.Status, e.Code)
	}
	return fmt.Sprintf("enroll: portal: HTTP %d: %s", e.Status, strings.TrimSpace(e.Body))
}

// RegisterTPM starts a TPM registration and returns the credential
// activation challenge.
func RegisterTPM(
	ctx context.Context, client *http.Client, raURL, idToken string, req RegisterRequest,
) (RegisterResponse, error) {
	if req.Platform == "" || len(req.EKCert) == 0 || len(req.AKPub) == 0 {
		return RegisterResponse{}, errors.New("enroll: register tpm: platform, ek_cert and ak_pub are required")
	}
	body := struct {
		Platform string `json:"platform"`
		EKCert   string `json:"ek_cert"`
		AKPub    string `json:"ak_pub"`
	}{req.Platform, b64url(req.EKCert), b64url(req.AKPub)}

	var out struct {
		RegistrationID  string    `json:"registration_id"`
		CredentialBlob  string    `json:"credential_blob"`
		EncryptedSecret string    `json:"encrypted_secret"`
		Expires         time.Time `json:"expires"`
	}
	if err := portalPost(ctx, client, raURL, "/portal/devices/tpm/register", idToken, body, &out); err != nil {
		return RegisterResponse{}, fmt.Errorf("enroll: register tpm: %w", err)
	}
	blob, err := unb64url(out.CredentialBlob)
	if err != nil {
		return RegisterResponse{}, fmt.Errorf("enroll: register tpm: credential_blob: %w", err)
	}
	secret, err := unb64url(out.EncryptedSecret)
	if err != nil {
		return RegisterResponse{}, fmt.Errorf("enroll: register tpm: encrypted_secret: %w", err)
	}
	if out.RegistrationID == "" || len(blob) == 0 || len(secret) == 0 {
		return RegisterResponse{}, errors.New("enroll: register tpm: incomplete response")
	}
	return RegisterResponse{
		RegistrationID:  out.RegistrationID,
		CredentialBlob:  blob,
		EncryptedSecret: secret,
		Expires:         out.Expires,
	}, nil
}

// ActivateTPM completes a registration with the secret recovered by
// TPM2_ActivateCredential.
func ActivateTPM(
	ctx context.Context, client *http.Client, raURL, idToken, registrationID string, secret []byte,
) (ActivateResponse, error) {
	if registrationID == "" || len(secret) == 0 {
		return ActivateResponse{}, errors.New("enroll: activate tpm: registration id and secret are required")
	}
	body := struct {
		Secret string `json:"secret"`
	}{b64url(secret)}
	var out struct {
		DeviceID       string `json:"device_id"`
		HardwareModule string `json:"hardware_module"`
	}
	path := "/portal/devices/tpm/register/" + registrationID + "/activate"
	if err := portalPost(ctx, client, raURL, path, idToken, body, &out); err != nil {
		return ActivateResponse{}, fmt.Errorf("enroll: activate tpm: %w", err)
	}
	if out.DeviceID == "" || out.HardwareModule == "" {
		return ActivateResponse{}, errors.New("enroll: activate tpm: incomplete response")
	}
	return ActivateResponse{DeviceID: out.DeviceID, HardwareModule: out.HardwareModule}, nil
}

// portalPost sends a bearer-authenticated JSON POST and decodes a 200 JSON
// answer into out; anything else becomes a *PortalError.
func portalPost(
	ctx context.Context, client *http.Client, raURL, path, idToken string, body, out any,
) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint := strings.TrimSuffix(raURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", portalAuthorization(idToken))
	req.Header.Set("Content-Type", "application/json")
	secure := *client
	secure.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := secure.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		pe := &PortalError{Status: resp.StatusCode, Body: string(data)}
		var doc struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &doc) == nil {
			pe.Code = doc.Error
		}
		return pe
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64url(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
