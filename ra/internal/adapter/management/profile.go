package management

import (
	"context"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// UpdateProfile forwards only descriptive claims from an already verified token.
func (c *Client) UpdateProfile(ctx context.Context, identity domain.Identity) error {
	req := struct {
		Issuer        string `json:"issuer"`
		Subject       string `json:"subject"`
		DisplayName   string `json:"display_name"`
		Username      string `json:"preferred_username"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}{c.issuer, identity.Subject, identity.DisplayName, identity.Username, identity.Email, identity.EmailVerified}
	return c.put(ctx, "/api/ra/people", req, nil)
}
