package signerd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Engine signs only bounded profiles using separately provisioned issuing keys.
type Engine struct {
	store        *Store
	issuers      map[string]Issuer
	installation string
	limits       Limits
	now          func() time.Time
	checkpoint   func(string) error
	verifyIssuer func(string) error
}

// New verifies and registers immutable issuer/key bindings. Roots never enter the
// online engine. Caller must validate issuer chains against provisioned roots.
func New(ctx context.Context, s *Store, installation string, issuers []Issuer, limits Limits) (*Engine, error) {
	limits = limits.defaults()
	if limits.Service < time.Minute || limits.VPNClient < time.Minute || limits.VPNServer < time.Minute || limits.CRL < time.Minute || limits.CRL > 7*24*time.Hour {
		return nil, ErrInvalid
	}
	e := &Engine{store: s, issuers: map[string]Issuer{}, installation: installation, limits: limits, now: time.Now}
	for _, i := range issuers {
		if (i.ID != "vpn" && i.ID != "management") || i.Certificate == nil || i.Key == nil || !i.Certificate.IsCA || i.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 || i.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 || i.KeyReference == "" {
			return nil, ErrInvalid
		}
		if _, ok := e.issuers[i.ID]; ok {
			return nil, ErrInvalid
		}
		pub, err := x509.MarshalPKIXPublicKey(i.Key.Public())
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pub, i.Certificate.RawSubjectPublicKeyInfo) {
			return nil, errors.New("issuer key mismatch")
		}
		pem := pki.PEMCertificate(i.Certificate.Raw)
		err = s.tx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO issuers(id,trust_domain,certificate_pem,key_reference) VALUES($1,$1,$2,$3) ON CONFLICT DO NOTHING`, i.ID, pem, i.KeyReference); err != nil {
				return err
			}
			var cert, ref string
			var enabled bool
			if err := tx.QueryRow(ctx, `SELECT certificate_pem,key_reference,enabled FROM issuers WHERE id=$1`, i.ID).Scan(&cert, &ref, &enabled); err != nil {
				return err
			}
			if cert != pem || ref != i.KeyReference || !enabled {
				return ErrConflict
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		e.issuers[i.ID] = i
	}
	if len(e.issuers) != 2 {
		return nil, ErrInvalid
	}
	return e, nil
}

func (e *Engine) point(name string) error {
	if e.checkpoint != nil {
		return e.checkpoint(name)
	}
	return nil
}

// Sign reserves immutable inputs before touching the private key. All callers
// must have been authorized by a handler or explicit host-local provisioning.
func (e *Engine) Sign(ctx context.Context, caller string, input Request) (Result, error) {
	if caller == "" || len(caller) > 512 {
		return Result{}, ErrInvalid
	}
	r, issuerID, err := e.normalize(input)
	if err != nil {
		return Result{}, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return Result{}, err
	}
	digest := pki.Fingerprint(raw)
	err = e.store.tx(ctx, func(tx pgx.Tx) error {
		// The issuer lock serializes reservation, renewal authorization and revocation.
		if err := e.lockIssuer(ctx, tx, issuerID); err != nil {
			return err
		}
		if err := e.checkRenewal(ctx, tx, r, caller); err != nil {
			return err
		}
		var existing string
		err := tx.QueryRow(ctx, `SELECT request_digest FROM signing_requests WHERE caller=$1 AND request_id=$2`, caller, r.RequestID).Scan(&existing)
		if err == nil {
			if existing != digest {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var serial string
		if err = tx.QueryRow(ctx, `UPDATE issuers SET next_serial=next_serial+1 WHERE id=$1 RETURNING (next_serial-1)::text`, issuerID).Scan(&serial); err != nil {
			return err
		}
		now := e.now().UTC().Truncate(time.Second)
		before := now.Add(-time.Minute)
		after := now.Add(time.Duration(r.LifetimeSeconds) * time.Second)
		issuer := e.issuers[issuerID].Certificate
		if before.Before(issuer.NotBefore) {
			before = issuer.NotBefore
		}
		if after.After(issuer.NotAfter) {
			after = issuer.NotAfter
		}
		if !after.After(now) || now.Before(issuer.NotBefore) {
			return ErrForbidden
		}
		_, err = tx.Exec(ctx, `INSERT INTO signing_requests(caller,request_id,request_digest,issuer_id,profile,state,serial,request_json,not_before,not_after) VALUES($1,$2,$3,$4,$5,'pending',$6::numeric,$7,$8,$9)`, caller, r.RequestID, digest, issuerID, r.Profile, serial, raw, before, after)
		return err
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Result{}, ErrConflict
		}
		return Result{}, err
	}
	if err = e.point("reserved"); err != nil {
		return Result{}, err
	}
	return e.finish(ctx, caller, r.RequestID, issuerID)
}

func (e *Engine) lockIssuer(ctx context.Context, tx pgx.Tx, id string) error {
	if e.verifyIssuer != nil {
		if err := e.verifyIssuer(id); err != nil {
			return ErrForbidden
		}
	}
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT enabled FROM issuers WHERE id=$1 FOR UPDATE`, id).Scan(&enabled); err != nil {
		return err
	}
	if !enabled {
		return ErrForbidden
	}
	return nil
}

func (e *Engine) finish(ctx context.Context, caller, id, issuerID string) (Result, error) {
	var result Result
	err := e.store.tx(ctx, func(tx pgx.Tx) error {
		if err := e.lockIssuer(ctx, tx, issuerID); err != nil {
			return err
		}
		var raw []byte
		var state, serial string
		var before, after time.Time
		if err := tx.QueryRow(ctx, `SELECT request_json,state,serial::text,not_before,not_after FROM signing_requests WHERE caller=$1 AND request_id=$2 AND issuer_id=$3 FOR UPDATE`, caller, id, issuerID).Scan(&raw, &state, &serial, &before, &after); err != nil {
			return err
		}
		var r Request
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if state == "issued" {
			return tx.QueryRow(ctx, `SELECT fingerprint,certificate_pem FROM certificates WHERE caller=$1 AND request_id=$2`, caller, id).Scan(&result.Fingerprint, &result.CertificatePEM)
		}
		if err := e.checkRenewal(ctx, tx, r, caller); err != nil {
			return err
		}
		if state != "pending" {
			return ErrConflict
		}
		issuer := e.issuers[issuerID]
		now := e.now()
		if !after.After(now) || now.Before(issuer.Certificate.NotBefore) || !now.Before(issuer.Certificate.NotAfter) {
			return ErrForbidden
		}
		csr, err := pki.CSR(r.CSR)
		if err != nil {
			return err
		}
		n, ok := new(big.Int).SetString(serial, 10)
		if !ok {
			return ErrInvalid
		}
		tpl, err := template(r, n, before, after)
		if err != nil {
			return err
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, issuer.Certificate, csr.PublicKey, issuer.Key)
		if err != nil {
			return err
		}
		if err = e.point("signed"); err != nil {
			return err
		}
		result = Result{Fingerprint: pki.Fingerprint(der), CertificatePEM: pki.PEMCertificate(der)}
		if _, err = tx.Exec(ctx, `INSERT INTO certificates(fingerprint,caller,request_id,certificate_pem,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6)`, result.Fingerprint, caller, id, result.CertificatePEM, before, after); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE signing_requests SET state='issued',completed_at=now() WHERE caller=$1 AND request_id=$2`, caller, id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO signing_audit(caller,operation,request_id,outcome) VALUES($1,'issue',$2,'issued')`, caller, id); err != nil {
			return err
		}
		return e.point("before_commit")
	})
	if err != nil {
		return Result{}, err
	}
	if err = e.point("committed"); err != nil {
		return Result{}, err
	}
	result.IssuerPEM = pki.PEMCertificate(e.issuers[issuerID].Certificate.Raw)
	return result, nil
}

// Lookup retries a durable request, including resuming an interrupted signature.
func (e *Engine) Lookup(ctx context.Context, caller, id string) (Result, error) {
	var issuer string
	if err := e.store.pool.QueryRow(ctx, `SELECT issuer_id FROM signing_requests WHERE caller=$1 AND request_id=$2`, caller, id).Scan(&issuer); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, ErrNotFound
		}
		return Result{}, err
	}
	return e.finish(ctx, caller, id, issuer)
}

// Recover resumes pending issuance after restart. Failed entries remain visible
// for investigation and do not prevent unrelated pending requests from recovery.
func (e *Engine) Recover(ctx context.Context) error {
	rows, err := e.store.pool.Query(ctx, `SELECT caller,request_id,issuer_id FROM signing_requests WHERE state='pending' ORDER BY created_at LIMIT 100`)
	if err != nil {
		return err
	}
	type item struct{ caller, id, issuer string }
	var pending []item
	for rows.Next() {
		var x item
		if err = rows.Scan(&x.caller, &x.id, &x.issuer); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, x)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var failures []error
	for _, x := range pending {
		if _, err = e.finish(ctx, x.caller, x.id, x.issuer); err != nil {
			if errors.Is(err, ErrForbidden) {
				markErr := e.store.tx(ctx, func(tx pgx.Tx) error {
					tag, updateErr := tx.Exec(ctx, `UPDATE signing_requests SET state='failed',completed_at=now(),error_code='authorization_expired' WHERE caller=$1 AND request_id=$2 AND state='pending'`, x.caller, x.id)
					if updateErr != nil {
						return updateErr
					}
					if tag.RowsAffected() == 0 {
						return nil
					}
					_, updateErr = tx.Exec(ctx, `INSERT INTO signing_audit(caller,operation,request_id,outcome) VALUES($1,'recover',$2,'authorization_expired')`, x.caller, x.id)
					return updateErr
				})
				if markErr != nil {
					failures = append(failures, markErr)
				}
			} else {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}
