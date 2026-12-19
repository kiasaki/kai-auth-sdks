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
	"strings"
	"time"
)

// LedgerEntry is one row in kai-auth's wallet ledger.
type LedgerEntry struct {
	ID                 string         `json:"id"`
	OrgID              string         `json:"org_id"`
	App                string         `json:"app"`
	UserID             *string        `json:"user_id"`
	Kind               string         `json:"kind"`
	AmountMicros       int64          `json:"amount_micros"`
	BalanceAfterMicros int64          `json:"balance_after_micros"`
	ExternalID         string         `json:"external_id"`
	Description        string         `json:"description"`
	Meta               map[string]any `json:"meta,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	Quantity           int64          `json:"quantity"`
	Unit               string         `json:"unit"`
	UnitPriceMicros    int64          `json:"unit_price_micros"`
	UnitSize           int64          `json:"unit_size"`
	Pricing            string         `json:"pricing"`
	Slice              bool           `json:"slice,omitempty"`
	SliceDay           string         `json:"slice_day,omitempty"`
	Meter              string         `json:"meter,omitempty"`
	Revision           int            `json:"revision,omitempty"`
	Finalized          *bool          `json:"finalized,omitempty"`
}

// LedgerPost is what an app sends to POST /v1/ledger. The app is the
// authenticated client id, never a field the caller chooses.
type LedgerPost struct {
	OrgID           string         `json:"org_id"`
	UserID          string         `json:"user_id,omitempty"`
	Kind            string         `json:"kind"`
	AmountMicros    int64          `json:"amount_micros"`
	ExternalID      string         `json:"external_id"`
	Description     string         `json:"description,omitempty"`
	Meta            map[string]any `json:"meta,omitempty"`
	Quantity        int64          `json:"quantity,omitempty"`
	Unit            string         `json:"unit,omitempty"`
	UnitPriceMicros int64          `json:"unit_price_micros,omitempty"`
	UnitSize        int64          `json:"unit_size,omitempty"`
	Pricing         string         `json:"pricing,omitempty"`
}

// LedgerResult is kai-auth's answer to a ledger post. On a replay Applied is
// false and Entry is the original row.
type LedgerResult struct {
	Entry         LedgerEntry `json:"entry"`
	Applied       bool        `json:"applied"`
	BalanceMicros int64       `json:"balance_micros"`
}

// Credit is an org's wallet and budget state for one app (and optionally one
// member). AvailableMicros is the wallet balance before the caller subtracts
// its own in-flight holds; use CreditGate to include them.
type Credit struct {
	OrgID                 string           `json:"org_id"`
	BalanceMicros         int64            `json:"balance_micros"`
	HeldMicros            int64            `json:"-"`
	AvailableMicros       int64            `json:"available_micros"`
	BudgetRemainingMicros *int64           `json:"budget_remaining_micros"`
	Currency              string           `json:"currency"`
	Allowed               bool             `json:"allowed"`
	ByAppMicros           map[string]int64 `json:"by_app_micros,omitempty"`
}

// WithHolds applies an app's local in-flight holds to a credit snapshot. The
// gate refuses when the balance or a budget is at or below zero after holds.
func (c Credit) WithHolds(heldMicros int64) Credit {
	if heldMicros < 0 {
		heldMicros = 0
	}
	c.HeldMicros = heldMicros
	c.AvailableMicros = c.BalanceMicros - heldMicros
	c.Allowed = c.AvailableMicros > 0 && (c.BudgetRemainingMicros == nil || *c.BudgetRemainingMicros > 0)
	return c
}

type cachedCredit struct {
	credit  Credit
	fetched time.Time
}

// Credit reads GET /v1/orgs/{id}/credit, cached for CreditTTL. The response is
// invalidated whenever this client flushes a ledger entry.
func (c *Client) Credit(ctx context.Context, orgID string) (Credit, error) {
	return c.CreditForUser(ctx, orgID, "")
}

// CreditForUser reads the same credit snapshot with a member's budget applied.
func (c *Client) CreditForUser(ctx context.Context, orgID, userID string) (Credit, error) {
	if orgID == "" {
		return Credit{}, errors.New("kaiauth: org id is required")
	}
	key := orgID + "\x00" + userID
	c.creditMu.Lock()
	if cached, ok := c.credits[key]; ok && c.now().Sub(cached.fetched) < c.creditTTL {
		c.creditMu.Unlock()
		return cached.credit, nil
	}
	c.creditMu.Unlock()

	q := url.Values{}
	if userID != "" {
		q.Set("user_id", userID)
	}
	path := "/v1/orgs/" + url.PathEscape(orgID) + "/credit"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var credit Credit
	found, err := c.get(ctx, path, &credit)
	if err != nil {
		return Credit{}, err
	}
	if !found {
		return Credit{}, fmt.Errorf("kaiauth: org %s not found", orgID)
	}
	credit.OrgID = orgID
	if credit.BalanceMicros != 0 && credit.AvailableMicros == 0 {
		credit.AvailableMicros = credit.BalanceMicros
	}
	c.creditMu.Lock()
	if c.credits == nil {
		c.credits = map[string]cachedCredit{}
	}
	c.credits[key] = cachedCredit{credit: credit, fetched: c.now()}
	c.creditMu.Unlock()
	return credit, nil
}

// CreditGate reads credit and subtracts the caller's local in-flight holds
// before deciding whether new work may start.
func (c *Client) CreditGate(ctx context.Context, orgID string, heldMicros int64) (Credit, error) {
	return c.CreditGateForUser(ctx, orgID, "", heldMicros)
}

// CreditGateForUser is CreditGate with a member's budget applied too.
func (c *Client) CreditGateForUser(ctx context.Context, orgID, userID string, heldMicros int64) (Credit, error) {
	credit, err := c.CreditForUser(ctx, orgID, userID)
	if err != nil {
		return Credit{}, err
	}
	return credit.WithHolds(heldMicros), nil
}

// ForgetCredit drops a cached credit snapshot for one org.
func (c *Client) ForgetCredit(orgID string) {
	c.creditMu.Lock()
	for key := range c.credits {
		if strings.HasPrefix(key, orgID+"\x00") {
			delete(c.credits, key)
		}
	}
	c.creditMu.Unlock()
}

// PostLedger writes one ledger entry. It is idempotent on (org, app,
// external_id): a retry returns the original entry with Applied false.
func (c *Client) PostLedger(ctx context.Context, entry LedgerPost) (LedgerResult, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return LedgerResult{}, err
	}
	path := "/v1/ledger"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Issuer+path, bytes.NewReader(raw))
	if err != nil {
		return LedgerResult{}, err
	}
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return LedgerResult{}, fmt.Errorf("kaiauth: %s: %w", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return LedgerResult{}, err
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return LedgerResult{}, fmt.Errorf("kaiauth: %s answered %d: %s", path, res.StatusCode, strings.TrimSpace(string(body)))
	}
	var result LedgerResult
	if err := json.Unmarshal(body, &result); err != nil {
		return LedgerResult{}, err
	}
	c.ForgetCredit(entry.OrgID)
	return result, nil
}
