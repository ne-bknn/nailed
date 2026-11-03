// Command signerd runs the management-only certificate signer. Host-local
// subcommands are the privileged backend of vpnctl's PKI workflows.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
	"github.com/ne-bknn/nailed/signerd"
)

var version = "dev"
var commit = "unknown"
var buildTime = "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: signerd run [--config <file>]")
	}
	if args[0] == "version" {
		fmt.Printf("signerd %s commit=%s built=%s\n", version, commit, buildTime)
		return nil
	}
	switch args[0] {
	case "run", "serve":
		f := flag.NewFlagSet("serve", flag.ContinueOnError)
		path := f.String("config", "/etc/signerd/config.yaml", "runtime configuration")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 {
			return signerd.ErrInvalid
		}
		cfg, err := signerd.ReadRuntimeConfig(*path)
		if err != nil {
			return err
		}
		return signerd.Run(ctx, cfg, slog.Default())
	case "bootstrap", "provision", "revoke":
		return local(ctx, args[0], args[1:])
	case "renew", "crl-refresh":
		return remote(ctx, args[0], args[1:])
	case "ca-sign", "ca-import", "root-crl":
		return caCommand(args[0], args[1:])
	case "key", "csr":
		return keyCommand(args[0], args[1:])
	default:
		return signerd.ErrInvalid
	}
}
func local(ctx context.Context, operation string, args []string) error {
	f := flag.NewFlagSet(operation, flag.ContinueOnError)
	dir := f.String("directory", "/var/lib/signerd/pki", "online PKI directory")
	dbEnv := f.String("database-env", "VPN_SIGNER_DSN", "environment variable holding verified-TLS signer DSN")
	offline := f.String("offline-directory", "", "separate offline-root directory")
	installation := f.String("installation", "", "installation identity")
	hosts := f.String("signer-hosts", "localhost,127.0.0.1", "comma-separated one-host service DNS/IP names")
	gateways := f.String("gateways", "gateway-a", "comma-separated gateway IDs")
	out := f.String("out", "", "new protected service directory")
	requestID := f.String("request-id", "", "stable idempotency key")
	profile := f.String("profile", signerd.ManagementService, "bounded certificate profile")
	identity := f.String("identity", "", "canonical service URI")
	cn := f.String("common-name", "", "VPN server common name")
	dns := f.String("dns", "", "comma-separated server names")
	ips := f.String("ips", "", "comma-separated server IPs")
	csrPath := f.String("csr", "", "optional CSR DER for a key held on another host")
	fp := f.String("fingerprint", "", "certificate to revoke")
	reason := f.Int("reason", 0, "permanent revocation reason code")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return signerd.ErrInvalid
	}
	if os.Geteuid() != 0 {
		return errors.New("host-local PKI provisioning requires root on the signer host")
	}
	if operation == "bootstrap" && (*offline == "" || *installation == "") {
		return errors.New("--offline-directory and --installation are required")
	}
	s, err := signerd.Open(ctx, os.Getenv(*dbEnv), false)
	if err != nil {
		return err
	}
	defer s.Close()
	if operation == "bootstrap" {
		if err = signerd.Bootstrap(ctx, s, signerd.BootstrapOptions{Directory: *dir, OfflineDirectory: *offline, Installation: *installation, SignerHosts: split(*hosts), Gateways: split(*gateways)}); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Bootstrap verified. Offline roots may now be unmounted; signer uses only online intermediates.")
		return nil
	}
	e, err := signerd.LoadEngine(ctx, s, *dir, signerd.Limits{})
	if err != nil {
		return err
	}
	if operation == "provision" {
		if *out == "" {
			return errors.New("--out is required")
		}
		var csr []byte
		if *csrPath != "" {
			csr, err = os.ReadFile(*csrPath)
			if err != nil {
				return err
			}
		}
		result, err := e.Provision(ctx, *out, signerd.Request{RequestID: *requestID, Profile: *profile, Identity: *identity, CommonName: *cn, DNSNames: split(*dns), IPAddresses: split(*ips), CSR: csr})
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	result, err := e.Revoke(ctx, "host-local", signerd.RevokeRequest{RequestID: *requestID, Fingerprint: *fp, Reason: *reason}, "")
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
func remote(ctx context.Context, operation string, args []string) error {
	f := flag.NewFlagSet(operation, flag.ContinueOnError)
	base := f.String("url", "", "signer HTTPS URL")
	expected := f.String("signer-identity", "", "exact signer URI")
	dir := f.String("directory", "", "public PKI/CRL cache directory")
	service := f.String("service-directory", "", "service credential directory")
	id := f.String("request-id", "", "stable renewal request ID")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *dir == "" || *service == "" {
		return signerd.ErrInvalid
	}
	if operation == "renew" {
		result, err := signerd.RenewService(ctx, *base, *expected, *dir, *service, *id)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	cert, err := signerd.ServiceCertificate(*service)
	if err != nil {
		return err
	}
	roots, lists, err := signerd.Trust(*dir)
	if err != nil {
		return err
	}
	client, err := signerd.NewClient(*base, *expected, cert, roots, lists)
	if err != nil {
		return err
	}
	return client.RefreshCRLs(ctx, *dir, lists)
}
func keyCommand(operation string, args []string) error {
	f := flag.NewFlagSet(operation, flag.ContinueOnError)
	keyPath := f.String("key", "", "owner-only PKCS8 key path")
	out := f.String("out", "", "CSR DER output")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *keyPath == "" {
		return signerd.ErrInvalid
	}
	if operation == "key" {
		if _, err := os.Lstat(*keyPath); !errors.Is(err, os.ErrNotExist) {
			return errors.New("refusing to overwrite existing key")
		}
		if err := os.MkdirAll(filepath.Dir(*keyPath), 0o700); err != nil {
			return err
		}
		key, err := pki.NewKey()
		if err != nil {
			return err
		}
		raw, err := pki.KeyPEM(key)
		if err != nil {
			return err
		}
		return mtls.CreateFile(*keyPath, raw, 0o600)
	}
	if *out == "" {
		return signerd.ErrInvalid
	}
	if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
		return errors.New("refusing to overwrite existing CSR")
	}
	key, err := pki.ReadKey(*keyPath)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		return err
	}
	return mtls.CreateFile(*out, csr, 0o600)
}
func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func caCommand(operation string, args []string) error {
	f := flag.NewFlagSet(operation, flag.ContinueOnError)
	dir := f.String("directory", "", "online PKI directory")
	rootDir := f.String("root-directory", "", "offline root directory")
	domain := f.String("domain", "", "vpn or management")
	root := f.String("root-certificate", "", "root PEM")
	issuer := f.String("issuer-certificate", "", "issuer PEM")
	key := f.String("key", "", "issuer private key")
	crl := f.String("root-crl", "", "root CRL DER")
	csr := f.String("csr", "", "CSR DER")
	name := f.String("name", "", "issuer common name")
	out := f.String("out", "", "output path")
	serial := f.String("revoke-serial", "", "issuer serial in decimal")
	reason := f.Int("reason", 0, "permanent revocation reason")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return signerd.ErrInvalid
	}
	if os.Geteuid() != 0 {
		return errors.New("offline CA operations require explicit root authority")
	}
	switch operation {
	case "ca-sign":
		return signerd.SignIntermediate(*rootDir, *csr, *name, *out)
	case "ca-import":
		return signerd.ImportDomain(*dir, *domain, *root, *issuer, *key, *crl)
	case "root-crl":
		return signerd.RootCRL(*rootDir, *out, *serial, *reason)
	}
	return signerd.ErrInvalid
}
