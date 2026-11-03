package signerd

import (
	"context"
	"crypto/x509"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type runtimeMetrics struct {
	registry   *prometheus.Registry
	available  prometheus.Gauge
	crlExpiry  *prometheus.GaugeVec
	leafExpiry prometheus.Gauge
	pending    prometheus.Gauge
	ready      atomic.Bool
}

func newMetrics() *runtimeMetrics {
	m := &runtimeMetrics{registry: prometheus.NewRegistry(), available: prometheus.NewGauge(prometheus.GaugeOpts{Name: "vpn_signer_authority_available", Help: "Whether the last signer maintenance cycle succeeded."}), crlExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "vpn_signer_crl_next_update_seconds", Help: "Expiry of the latest durable CRL."}, []string{"issuer"}), leafExpiry: prometheus.NewGauge(prometheus.GaugeOpts{Name: "vpn_signer_service_certificate_not_after_seconds", Help: "Expiry of the active signer TLS credential."}), pending: prometheus.NewGauge(prometheus.GaugeOpts{Name: "vpn_signer_pending_requests", Help: "Reserved requests awaiting durable issuance."})}
	m.registry.MustRegister(m.available, m.crlExpiry, m.leafExpiry, m.pending)
	return m
}
func (e *Engine) updateMetrics(ctx context.Context, m *runtimeMetrics, leaf *x509.Certificate, healthy bool) {
	if leaf != nil {
		m.leafExpiry.Set(float64(leaf.NotAfter.Unix()))
		if !time.Now().Before(leaf.NotAfter) {
			healthy = false
		}
	}
	var count int64
	if err := e.store.pool.QueryRow(ctx, `SELECT count(*) FROM signing_requests WHERE state='pending'`).Scan(&count); err != nil {
		healthy = false
	} else {
		m.pending.Set(float64(count))
	}
	for _, id := range []string{"vpn", "management"} {
		der, err := e.CRL(ctx, id)
		if err != nil {
			healthy = false
			continue
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			healthy = false
			continue
		}
		m.crlExpiry.WithLabelValues(id).Set(float64(crl.NextUpdate.Unix()))
		if !time.Now().Before(crl.NextUpdate) {
			healthy = false
		}
		if e.verifyIssuer != nil && e.verifyIssuer(id) != nil {
			healthy = false
		}
	}
	m.ready.Store(healthy)
	if healthy {
		m.available.Set(1)
	} else {
		m.available.Set(0)
	}
}
