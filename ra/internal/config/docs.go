package config

func GeneratedDocs() (example, reference []byte, err error) {
	example, err = Spec().ExampleYAML(map[string]any{
		"external_url":      "https://trust.example.internal",
		"postgres_dsn":      "postgres://nailed_ra@127.0.0.1:5432/nailed_ra",
		"openbao.addr":      "https://bao.example.internal:8200",
		"openbao.role_id":   "replace-me",
		"openbao.secret_id": "replace-me",
		"oidc.issuer":       "https://idp.example.internal",
		"oidc.client_id":    "nailed",
		"attest.tpm_roots":  "/etc/nailed-ra/tpm-roots",
	})
	if err != nil {
		return nil, nil, err
	}
	return example, Spec().MarkdownReference(), nil
}
