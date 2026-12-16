package kaiauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// The service API: what an app asks kai-auth about people and orgs outside a
// browser request, authenticated with its client credentials.

// OrgIdentity is one external account bound to an org in kai-auth.
type OrgIdentity struct {
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
	Login    string `json:"login"`
}

// OrgInfo is an org as kai-auth knows it.
type OrgInfo struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Slug       string        `json:"slug"`
	Domain     string        `json:"domain"`
	Personal   bool          `json:"personal"`
	Identities []OrgIdentity `json:"identities"`
}

var (
	// ErrIdentityConflict means the GitHub account or the org already has an
	// identity binding on kai-auth.
	ErrIdentityConflict = errors.New("kaiauth: identity is already bound")
	// ErrNotAllowed means the actor named in the bind is not an org admin.
	ErrNotAllowed = errors.New("kaiauth: actor is not an org admin")
)

// Member is one person in an org.
type Member struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Role   string `json:"role"`
}

// User reads one person's identity snapshot. A deleted account is nil, nil.
func (c *Client) User(ctx context.Context, userID string) (*Snapshot, error) {
	var snap Snapshot
	found, err := c.get(ctx, "/v1/users/"+url.PathEscape(userID), &snap)
	if err != nil || !found {
		return nil, err
	}
	return &snap, nil
}

// Org reads one org. A deleted org is nil, nil.
func (c *Client) Org(ctx context.Context, orgID string) (*OrgInfo, error) {
	var org OrgInfo
	found, err := c.get(ctx, "/v1/orgs/"+url.PathEscape(orgID), &org)
	if err != nil || !found {
		return nil, err
	}
	return &org, nil
}

// OrgByIdentity reads the org a provider identity is bound to. An unbound
// identity is nil, nil.
func (c *Client) OrgByIdentity(ctx context.Context, provider, subject string) (*OrgInfo, error) {
	var org OrgInfo
	found, err := c.get(ctx, "/v1/orgs/by-identity/"+url.PathEscape(provider)+"/"+url.PathEscape(subject), &org)
	if err != nil || !found {
		return nil, err
	}
	return &org, nil
}

// BindOrgIdentity binds one provider identity to an org on behalf of an org
// admin. kai-auth refuses a conflict with ErrIdentityConflict and a non-admin
// actor with ErrNotAllowed. A missing org is nil, nil.
func (c *Client) BindOrgIdentity(ctx context.Context, orgID, provider, subject, login, actorUserID string) (*OrgInfo, error) {
	raw, err := json.Marshal(map[string]string{
		"subject": subject, "login": login, "actor_user_id": actorUserID,
	})
	if err != nil {
		return nil, err
	}
	path := "/v1/orgs/" + url.PathEscape(orgID) + "/identities/" + url.PathEscape(provider)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.cfg.Issuer+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kaiauth: %s: %w", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	switch res.StatusCode {
	case http.StatusOK:
		var org OrgInfo
		if err := json.Unmarshal(body, &org); err != nil {
			return nil, err
		}
		return &org, nil
	case http.StatusNotFound:
		return nil, nil
	case http.StatusConflict:
		return nil, ErrIdentityConflict
	case http.StatusForbidden:
		return nil, ErrNotAllowed
	default:
		return nil, fmt.Errorf("kaiauth: %s answered %d", path, res.StatusCode)
	}
}

// Members lists an org's members and their roles.
func (c *Client) Members(ctx context.Context, orgID string) ([]Member, error) {
	var body struct {
		Items []Member `json:"items"`
	}
	if _, err := c.get(ctx, "/v1/orgs/"+url.PathEscape(orgID)+"/members", &body); err != nil {
		return nil, err
	}
	return body.Items, nil
}

func (c *Client) get(ctx context.Context, path string, into any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Issuer+path, nil)
	if err != nil {
		return false, err
	}
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("kaiauth: %s: %w", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return false, err
	}
	switch {
	case res.StatusCode == http.StatusNotFound:
		return false, nil
	case res.StatusCode != http.StatusOK:
		return false, fmt.Errorf("kaiauth: %s answered %d", path, res.StatusCode)
	}
	return true, json.Unmarshal(body, into)
}
