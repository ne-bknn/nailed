package signerd

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"github.com/jackc/pgx/v5"
)

func (e *Engine) renewalSource(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, fp string) (Request, error) {
	var raw []byte
	var before, after time.Time
	var revoked bool
	err := q.QueryRow(ctx, `SELECT r.request_json,c.not_before,c.not_after,EXISTS(SELECT 1 FROM revocations v WHERE v.fingerprint=c.fingerprint) FROM certificates c JOIN signing_requests r USING(caller,request_id) WHERE c.fingerprint=$1`, fp).Scan(&raw, &before, &after, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, ErrForbidden
	}
	if err != nil {
		return Request{}, err
	}
	if revoked || e.now().Before(before) || !e.now().Before(after) {
		return Request{}, ErrForbidden
	}
	var r Request
	err = json.Unmarshal(raw, &r)
	return r, err
}

func (e *Engine) checkRenewal(ctx context.Context, tx pgx.Tx, r Request, caller string) error {
	if r.RenewalFrom == "" {
		return nil
	}
	old, err := e.renewalSource(ctx, tx, r.RenewalFrom)
	if err != nil {
		return err
	}
	if old.Profile != ManagementService || r.Profile != old.Profile || old.Identity != caller || r.Identity != old.Identity || r.CommonName != old.CommonName || r.LifetimeSeconds != old.LifetimeSeconds || !slices.Equal(r.DNSNames, old.DNSNames) || !slices.Equal(r.IPAddresses, old.IPAddresses) {
		return ErrForbidden
	}
	return nil
}

// Renew allows key rotation, but only within the current credential's exact
// identity/profile/SAN authority. Revocation is rechecked under the issuer lock
// before reservation and before issuance commit.
func (e *Engine) Renew(ctx context.Context, caller string, peer *x509.Certificate, r Renewal) (Result, error) {
	old, err := e.renewalSource(ctx, e.store.pool, pki.Fingerprint(peer.Raw))
	if err != nil {
		return Result{}, err
	}
	if old.Profile != ManagementService || old.Identity != caller {
		return Result{}, ErrForbidden
	}
	old.RequestID = r.RequestID
	old.CSR = r.CSR
	old.RenewalFrom = pki.Fingerprint(peer.Raw)
	return e.Sign(ctx, caller, old)
}

func validReason(r int) bool {
	switch r {
	case 0, 1, 2, 3, 4, 5, 9, 10:
		return true
	}
	return false
}

// Revoke persists an immutable revocation before attempting CRL publication.
// profile restricts remote control callers to VPN client credentials; host-local
// operator calls use an empty profile to administer service/server credentials.
func (e *Engine) Revoke(ctx context.Context, caller string, r RevokeRequest, profile string) (RevocationResult, error) {
	if !identifier.MatchString(r.RequestID) || !fingerprint.MatchString(r.Fingerprint) || !validReason(r.Reason) {
		return RevocationResult{}, ErrInvalid
	}
	var out RevocationResult
	var issuer string
	err := e.store.tx(ctx, func(tx pgx.Tx) error {
		var actualProfile string
		err := tx.QueryRow(ctx, `SELECT issuer_id,profile FROM signing_requests JOIN certificates USING(caller,request_id) WHERE fingerprint=$1`, r.Fingerprint).Scan(&issuer, &actualProfile)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if profile != "" && profile != actualProfile {
			return ErrForbidden
		}
		if err = e.lockIssuer(ctx, tx, issuer); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO revocation_requests(caller,request_id,fingerprint,reason) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, caller, r.RequestID, r.Fingerprint, r.Reason); err != nil {
			return err
		}
		var fp string
		var reason int
		if err = tx.QueryRow(ctx, `SELECT fingerprint,reason FROM revocation_requests WHERE caller=$1 AND request_id=$2`, caller, r.RequestID).Scan(&fp, &reason); err != nil {
			return err
		}
		if fp != r.Fingerprint || reason != r.Reason {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `INSERT INTO revocations(fingerprint,reason,revoked_at,caller,request_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT(fingerprint) DO NOTHING`, r.Fingerprint, r.Reason, e.now().UTC().Truncate(time.Second), caller, r.RequestID)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT reason,revoked_at FROM revocations WHERE fingerprint=$1`, r.Fingerprint).Scan(&reason, &out.RevokedAt); err != nil {
			return err
		}
		if reason != r.Reason {
			return ErrConflict
		}
		if tag.RowsAffected() > 0 {
			_, err = tx.Exec(ctx, `INSERT INTO signing_audit(caller,operation,request_id,outcome) VALUES($1,'revoke',$2,'recorded')`, caller, r.RequestID)
		}
		return err
	})
	if err != nil {
		return out, err
	}
	_, err = e.RefreshCRL(ctx, issuer, true)
	out.CRLPublished = err == nil
	return out, nil
}

// RefreshCRL commits the number and signed bytes together, holding the same
// issuer lock used by revocation. A crash may repeat signing but cannot publish
// a reused number with different contents. Periodic generation needs no new bans.
func (e *Engine) RefreshCRL(ctx context.Context, id string, force bool) ([]byte, error) {
	issuer, ok := e.issuers[id]
	if !ok {
		return nil, ErrNotFound
	}
	var result []byte
	err := e.store.tx(ctx, func(tx pgx.Tx) error {
		if err := e.lockIssuer(ctx, tx, id); err != nil {
			return err
		}
		now := e.now().UTC().Truncate(time.Second)
		if now.Before(issuer.Certificate.NotBefore) || !now.Before(issuer.Certificate.NotAfter) {
			return ErrForbidden
		}
		var next time.Time
		err := tx.QueryRow(ctx, `SELECT der,next_update FROM crls WHERE issuer_id=$1 ORDER BY number DESC LIMIT 1`, id).Scan(&result, &next)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Also detect revocations absent from the last published CRL after a crash.
		var dirty bool
		if err == nil {
			last, parseErr := x509.ParseRevocationList(result)
			if parseErr != nil {
				return parseErr
			}
			var count int64
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM revocations v JOIN certificates c USING(fingerprint) JOIN signing_requests r ON r.caller=c.caller AND r.request_id=c.request_id WHERE r.issuer_id=$1`, id).Scan(&count); err != nil {
				return err
			}
			dirty = int64(len(last.RevokedCertificateEntries)) != count
			if !force && !dirty && next.After(now.Add(e.limits.CRL/3)) {
				return nil
			}
		}
		rows, err := tx.Query(ctx, `SELECT r.serial::text,v.revoked_at,v.reason FROM revocations v JOIN certificates c USING(fingerprint) JOIN signing_requests r ON r.caller=c.caller AND r.request_id=c.request_id WHERE r.issuer_id=$1 ORDER BY r.serial`, id)
		if err != nil {
			return err
		}
		var entries []x509.RevocationListEntry
		for rows.Next() {
			var serial string
			var entry x509.RevocationListEntry
			if err = rows.Scan(&serial, &entry.RevocationTime, &entry.ReasonCode); err != nil {
				rows.Close()
				return err
			}
			n, ok := new(big.Int).SetString(serial, 10)
			if !ok {
				rows.Close()
				return ErrInvalid
			}
			entry.SerialNumber = n
			entries = append(entries, entry)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		var number int64
		if err = tx.QueryRow(ctx, `UPDATE issuers SET last_crl_number=last_crl_number+1 WHERE id=$1 RETURNING last_crl_number`, id).Scan(&number); err != nil {
			return err
		}
		next = now.Add(e.limits.CRL)
		if next.After(issuer.Certificate.NotAfter) {
			next = issuer.Certificate.NotAfter
		}
		tpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now, NextUpdate: next, RevokedCertificateEntries: entries}
		result, err = x509.CreateRevocationList(rand.Reader, tpl, issuer.Certificate, issuer.Key)
		if err != nil {
			return err
		}
		if err = e.point("crl_signed"); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO crls(issuer_id,number,this_update,next_update,der) VALUES($1,$2,$3,$4,$5)`, id, number, now, next, result); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO signing_audit(caller,operation,request_id,outcome) VALUES('signer','crl',$1,'published')`, id+":"+big.NewInt(number).String())
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// CRL returns only a durably published list, even if it has expired. Consumers
// must validate freshness; retrieval is never evidence that a list is usable.
func (e *Engine) CRL(ctx context.Context, id string) ([]byte, error) {
	var der []byte
	err := e.store.pool.QueryRow(ctx, `SELECT der FROM crls WHERE issuer_id=$1 ORDER BY number DESC LIMIT 1`, id).Scan(&der)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return der, err
}
