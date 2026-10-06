package domain

// Identity is the SSO subject established by the OIDC verifier (PLAN.md §4).
// PolicyService derives subject/SAN fields from this — never from client input.
type Identity struct {
	// Subject is the IdP's stable subject claim (sub). The durable user key.
	Subject       string
	Email         string
	EmailVerified bool
	DisplayName   string
	Username      string
	// Groups are IdP group/role claims, used by PolicyService for authorization.
	Groups []string
}

// Valid reports whether the identity carries the minimum required claims.
func (i Identity) Valid() bool {
	return i.Subject != ""
}
