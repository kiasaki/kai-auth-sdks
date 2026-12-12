package kaiauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// The service API: what an app asks kai-auth about people and orgs outside a
// browser request, authenticated with its client credentials.

// OrgInfo is an org as kai-auth knows it.
type OrgInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Domain string `json:"domain"`
}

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
