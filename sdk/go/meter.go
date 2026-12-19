package kaiauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
)

// MeterSchema is the shared usage-rollup table. An app writes increments to
// it on the hot path (one UPSERT per batch, never a kai-auth call), and a
// close job turns each finished UTC day into one ledger line per org, meter
// and member. Billed_quantity and billed_micros record how much of the row
// has already been posted, so re-closing a row after a late event posts only
// the difference and a crash between the product write and the close is a
// harmless retry.
const MeterSchema = `
CREATE TABLE IF NOT EXISTS usage_rollup (
	org_id text NOT NULL,
	user_id text NOT NULL DEFAULT '',
	meter text NOT NULL,
	day date NOT NULL,
	quantity bigint NOT NULL DEFAULT 0,
	accrued_micros bigint NOT NULL DEFAULT 0,
	billed_quantity bigint NOT NULL DEFAULT 0,
	billed_micros bigint NOT NULL DEFAULT 0,
	pricing text NOT NULL DEFAULT 'unit' CHECK (pricing IN ('unit','cost')),
	unit text NOT NULL DEFAULT '',
	unit_price_micros bigint NOT NULL DEFAULT 0,
	unit_size bigint NOT NULL DEFAULT 1,
	price_version text NOT NULL DEFAULT '',
	ref text NOT NULL DEFAULT '',
	slice_posted_at timestamptz,
	slice_finalized boolean NOT NULL DEFAULT false,
	slice_offset_quantity bigint NOT NULL DEFAULT 0,
	slice_offset_micros bigint NOT NULL DEFAULT 0,
	updated_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (org_id, user_id, meter, day)
);
CREATE INDEX IF NOT EXISTS usage_rollup_due ON usage_rollup(day)
	WHERE quantity > billed_quantity OR accrued_micros > billed_micros;
`

// MeterSliceMigration upgrades an existing usage_rollup to daily slice
// posting. Unsent ledger_outbox usage deltas are folded back out of the billed
// position so the slice synchronizer posts them, and days that were already
// fully posted stay finalized without replaying the whole history.
const MeterSliceMigration = `
ALTER TABLE usage_rollup ADD COLUMN IF NOT EXISTS slice_posted_at timestamptz;
ALTER TABLE usage_rollup ADD COLUMN IF NOT EXISTS slice_finalized boolean NOT NULL DEFAULT false;
ALTER TABLE usage_rollup ADD COLUMN IF NOT EXISTS slice_offset_quantity bigint NOT NULL DEFAULT 0;
ALTER TABLE usage_rollup ADD COLUMN IF NOT EXISTS slice_offset_micros bigint NOT NULL DEFAULT 0;
UPDATE usage_rollup u SET
	billed_quantity = GREATEST(0, u.billed_quantity - COALESCE(b.delta_quantity, 0)),
	billed_micros = GREATEST(0, u.billed_micros - COALESCE(b.delta_micros, 0))
FROM (
	SELECT org_id, user_id,
		COALESCE(meta->>'meter', '') AS meter,
		(meta->>'window')::date AS day,
		SUM(COALESCE((meta->>'delta_quantity')::bigint, 0)) AS delta_quantity,
		SUM(-amount_micros) AS delta_micros
	FROM ledger_outbox
	WHERE sent_at IS NULL AND kind='usage' AND meta ? 'window' AND meta ? 'meter'
	GROUP BY 1,2,3,4
) b
WHERE u.org_id=b.org_id AND u.user_id=b.user_id AND u.meter=b.meter AND u.day=b.day;
DELETE FROM ledger_outbox WHERE sent_at IS NULL AND kind='usage';
UPDATE usage_rollup SET slice_finalized=true
WHERE day < (now() AT TIME ZONE 'UTC')::date
	AND quantity <= billed_quantity AND accrued_micros <= billed_micros;
`

// DefaultCloseGrace is how long after UTC midnight a scheduler waits before
// closing the day that just ended, so writes near the boundary settle.
const DefaultCloseGrace = 15 * time.Minute

// Price is one meter's charge. Pricing "unit" bills
// round(quantity * UnitPriceMicros / UnitSize) micros (10_000_000 micros per
// dollar per 1_000_000 requests, for example); pricing "cost" bills the
// AccruedMicros the app recorded with each event, for a unit whose provider
// price varies per call (inference tokens, bot sandbox whose per-segment
// rounding is preserved). UnitSize defaults to 1.
type Price struct {
	App             string `json:"app,omitempty"`
	Meter           string `json:"meter"`
	Unit            string `json:"unit"`
	Pricing         string `json:"pricing"`
	UnitPriceMicros int64  `json:"unit_price_micros"`
	UnitSize        int64  `json:"unit_size,omitempty"`
	PriceVersion    string `json:"price_version"`
	EffectiveFrom   string `json:"effective_from,omitempty"`
}

// PriceCatalog is the app's copy of kai-auth's price catalog, keyed by meter.
type PriceCatalog map[string]Price

func normalizePrice(meter string, p Price) (Price, error) {
	if p.Pricing == "" {
		p.Pricing = "unit"
	}
	if p.UnitSize <= 0 {
		p.UnitSize = 1
	}
	if p.Pricing != "unit" && p.Pricing != "cost" {
		return Price{}, fmt.Errorf("kaiauth: meter %q has unknown pricing %q", meter, p.Pricing)
	}
	if p.Pricing == "unit" && p.UnitPriceMicros < 0 {
		return Price{}, fmt.Errorf("kaiauth: meter %q has a negative price", meter)
	}
	return p, nil
}

func (c PriceCatalog) price(meter string) (Price, error) {
	p, ok := c[meter]
	if !ok {
		return Price{}, fmt.Errorf("kaiauth: no price for meter %q", meter)
	}
	return normalizePrice(meter, p)
}

func clonePriceCatalog(catalog PriceCatalog) PriceCatalog {
	out := make(PriceCatalog, len(catalog))
	for meter, price := range catalog {
		out[meter] = price
	}
	return out
}

// Pricing reads GET /v1/pricing, the price catalog for the calling app, cached
// for PricingTTL. The catalog is also snapshotted into each rollup row on its
// first write of the day, so a later catalog change affects future days only.
func (c *Client) Pricing(ctx context.Context) (PriceCatalog, error) {
	c.pricingMu.Lock()
	if c.pricing != nil && c.now().Sub(c.pricingAt) < c.pricingTTL {
		catalog := clonePriceCatalog(c.pricing)
		c.pricingMu.Unlock()
		return catalog, nil
	}
	c.pricingMu.Unlock()

	var body struct {
		Items []Price `json:"items"`
	}
	found, err := c.get(ctx, "/v1/pricing", &body)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("kaiauth: /v1/pricing is not available on this server")
	}
	catalog := make(PriceCatalog, len(body.Items))
	for _, price := range body.Items {
		if price.Meter == "" {
			continue
		}
		if price.Pricing == "" {
			price.Pricing = "unit"
		}
		if price.UnitSize <= 0 {
			price.UnitSize = 1
		}
		catalog[price.Meter] = price
	}
	c.pricingMu.Lock()
	c.pricing = catalog
	c.pricingAt = c.now()
	c.pricingMu.Unlock()
	return clonePriceCatalog(catalog), nil
}

// ForgetPricing drops the cached price catalog, so the next Pricing call
// reads kai-auth again.
func (c *Client) ForgetPricing() {
	c.pricingMu.Lock()
	c.pricing = nil
	c.pricingAt = time.Time{}
	c.pricingMu.Unlock()
}

// Increment is what one event adds to the rollup. Day is truncated to UTC;
// AccruedMicros is only read for a "cost" meter.
type Increment struct {
	OrgID         string
	UserID        string
	Meter         string
	Day           time.Time
	Quantity      int64
	AccruedMicros int64
	Ref           string
}

func (inc Increment) day() time.Time {
	t := inc.Day.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func (inc Increment) validate() error {
	if strings.TrimSpace(inc.OrgID) == "" {
		return errors.New("kaiauth: meter increment needs an org id")
	}
	if strings.TrimSpace(inc.Meter) == "" {
		return errors.New("kaiauth: meter increment needs a meter")
	}
	if inc.Day.IsZero() {
		return errors.New("kaiauth: meter increment needs a day")
	}
	if inc.Quantity < 0 || inc.AccruedMicros < 0 {
		return errors.New("kaiauth: meter increment must not be negative")
	}
	if inc.Quantity == 0 && inc.AccruedMicros == 0 {
		return errors.New("kaiauth: meter increment must add quantity or accrued cost")
	}
	return nil
}

// Meter writes usage rolls up for one app. DB is the app's database; Client
// is used for the credit gate and, when Prices is missing a meter, the
// cached price catalog; never on the record path while Prices covers it.
type Meter struct {
	DB     *sql.DB
	Client *Client
	Prices PriceCatalog
	Now    func() time.Time

	pricesMu sync.Mutex
	fetched  PriceCatalog

	sliceMu      sync.Mutex
	sliceFail    map[string]sliceBackoff
	failAttempts map[string]int
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// SetPrices replaces the meter's static price snapshot. It is safe to call
// while requests are being recorded; a later priceFor sees the new catalog.
func (m *Meter) SetPrices(catalog PriceCatalog) {
	m.pricesMu.Lock()
	m.Prices = clonePriceCatalog(catalog)
	m.pricesMu.Unlock()
}

func (m *Meter) localPrice(meter string) (Price, bool, error) {
	m.pricesMu.Lock()
	p, ok := m.Prices[meter]
	if !ok {
		p, ok = m.fetched[meter]
	}
	m.pricesMu.Unlock()
	if !ok {
		return Price{}, false, nil
	}
	normalized, err := normalizePrice(meter, p)
	return normalized, true, err
}

// priceFor returns the meter's price from Prices, falling back to the
// Client's cached GET /v1/pricing catalog when the static catalog has no
// entry. A price present but invalid in Prices is reported rather than
// masked by a fetch.
func (m *Meter) priceFor(ctx context.Context, meter string) (Price, error) {
	p, ok, err := m.localPrice(meter)
	if ok || err != nil {
		return p, err
	}
	if m.Client == nil {
		return Price{}, fmt.Errorf("kaiauth: no price for meter %q", meter)
	}
	catalog, err := m.Client.Pricing(ctx)
	if err != nil {
		return Price{}, fmt.Errorf("kaiauth: read price catalog: %w", err)
	}
	m.pricesMu.Lock()
	m.fetched = catalog
	m.pricesMu.Unlock()
	return catalog.price(meter)
}

// Add atomically adds one event's quantity to its (org, member, meter, day)
// row inside the caller's transaction, so usage and the product write commit
// together. The first write to a row fixes its price for that day; a later
// catalog change applies to future days, never retroactively.
func (m *Meter) Add(ctx context.Context, exec Execer, inc Increment) error {
	if err := inc.validate(); err != nil {
		return err
	}
	price, err := m.priceFor(ctx, inc.Meter)
	if err != nil {
		return err
	}
	accrued := int64(0)
	if price.Pricing == "cost" {
		accrued = inc.AccruedMicros
	}
	_, err = exec.ExecContext(ctx, `
		INSERT INTO usage_rollup(org_id,user_id,meter,day,quantity,accrued_micros,pricing,unit,unit_price_micros,unit_size,price_version,ref)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (org_id,user_id,meter,day) DO UPDATE SET
			quantity = usage_rollup.quantity + EXCLUDED.quantity,
			accrued_micros = CASE WHEN usage_rollup.pricing = 'cost'
				THEN usage_rollup.accrued_micros + EXCLUDED.accrued_micros
				ELSE usage_rollup.accrued_micros END,
			updated_at = now()`,
		inc.OrgID, inc.UserID, inc.Meter, inc.day(), inc.Quantity, accrued,
		price.Pricing, price.Unit, price.UnitPriceMicros, price.UnitSize, price.PriceVersion, inc.Ref)
	return err
}

// rollupKey is the identity of one rollup row.
type rollupKey struct {
	org, user, meter string
	day              time.Time
}

// MemoryMeter buffers increments in memory for a high-volume path (a
// proxied request, a tool call) and flushes them as atomic UPSERTs on a
// timer or a threshold, the way kai-tunnels already flushes its request
// counters. A crash loses at most one flush window; a close job or a
// settlement path that must be exact uses Add in its transaction instead.
type MemoryMeter struct {
	mu       sync.Mutex
	flushMu  sync.Mutex
	meter    *Meter
	rows     map[rollupKey]*Increment
	inflight map[rollupKey]*Increment
	n        int
}

func NewMemoryMeter(m *Meter) *MemoryMeter {
	return &MemoryMeter{meter: m, rows: map[rollupKey]*Increment{}, inflight: map[rollupKey]*Increment{}}
}

// Add buffers one increment. The price is checked here so a missing catalog
// entry fails the caller, not the later flush.
func (mm *MemoryMeter) Add(inc Increment) error {
	if err := inc.validate(); err != nil {
		return err
	}
	price, err := mm.meter.priceFor(context.Background(), inc.Meter)
	if err != nil {
		return err
	}
	accrued := int64(0)
	if price.Pricing == "cost" {
		accrued = inc.AccruedMicros
	}
	return mm.addValidated(inc, accrued)
}

// AddUnpriced buffers one increment without resolving its price, so a hot
// path never reaches kai-auth. The price is resolved when the batch flushes;
// a missing catalog entry fails the flush and restores the batch rather than
// dropping the events. AccruedMicros is kept for cost-priced meters.
func (mm *MemoryMeter) AddUnpriced(inc Increment) error {
	if err := inc.validate(); err != nil {
		return err
	}
	return mm.addValidated(inc, inc.AccruedMicros)
}

func (mm *MemoryMeter) addValidated(inc Increment, accrued int64) error {
	day := inc.day()
	key := rollupKey{org: inc.OrgID, user: inc.UserID, meter: inc.Meter, day: day}
	mm.mu.Lock()
	defer mm.mu.Unlock()
	row := mm.rows[key]
	if row == nil {
		row = &Increment{OrgID: inc.OrgID, UserID: inc.UserID, Meter: inc.Meter, Day: day, Ref: inc.Ref}
		mm.rows[key] = row
	}
	row.Quantity += inc.Quantity
	row.AccruedMicros += accrued
	mm.n++
	return nil
}

// Buffered returns the unbilled charge held in memory for one org (and
// optionally one member), using the meter's local price snapshot. It is the
// in-flight part a credit gate must add to PendingMicros so a burst cannot
// overspend between flushes. It reports an error rather than fetching a price
// from kai-auth when the catalog has not been loaded yet.
func (mm *MemoryMeter) Buffered(orgID, userID string) (Pending, error) {
	mm.mu.Lock()
	rows := make([]Increment, 0, len(mm.rows)+len(mm.inflight))
	for k, row := range mm.rows {
		if k.org == orgID {
			rows = append(rows, *row)
		}
	}
	for k, row := range mm.inflight {
		if k.org == orgID {
			rows = append(rows, *row)
		}
	}
	mm.mu.Unlock()
	var out Pending
	for _, row := range rows {
		price, ok, err := mm.meter.localPrice(row.Meter)
		if err != nil {
			return Pending{}, err
		}
		if !ok {
			return Pending{}, fmt.Errorf("kaiauth: no price loaded for meter %q", row.Meter)
		}
		due := dueMicros(price.Pricing, row.Quantity, row.AccruedMicros, price.UnitPriceMicros, price.UnitSize)
		out.Org += due
		if userID != "" && row.UserID == userID {
			out.User += due
		}
	}
	return out, nil
}

// Pending is how many buffered increments are waiting to flush.
func (mm *MemoryMeter) Pending() int {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	return mm.n
}

// Flush writes every buffered row to the rollup. On a database error the
// unwritten rows are merged back into the buffer and returned, so nothing
// counted is dropped; a retry adds them once because the rows are removed
// only after their upsert succeeded. Rows being flushed stay visible as
// in-flight to Buffered, so a credit gate reading the rollup mid-flush never
// sees a gap: it may briefly count a row twice, never zero times.
func (mm *MemoryMeter) Flush(ctx context.Context, exec Execer) error {
	mm.flushMu.Lock()
	defer mm.flushMu.Unlock()
	mm.mu.Lock()
	pending := mm.rows
	mm.rows = map[rollupKey]*Increment{}
	mm.inflight = pending
	mm.n = 0
	mm.mu.Unlock()
	keys := make([]rollupKey, 0, len(pending))
	for k := range pending {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if !a.day.Equal(b.day) {
			return a.day.Before(b.day)
		}
		if a.org != b.org {
			return a.org < b.org
		}
		if a.user != b.user {
			return a.user < b.user
		}
		return a.meter < b.meter
	})
	var firstErr error
	for _, k := range keys {
		inc := pending[k]
		if err := mm.meter.Add(ctx, exec, *inc); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			mm.mu.Lock()
			if existing, ok := mm.rows[k]; ok {
				existing.Quantity += inc.Quantity
				existing.AccruedMicros += inc.AccruedMicros
			} else {
				copy := *inc
				mm.rows[k] = &copy
			}
			delete(mm.inflight, k)
			mm.n++
			mm.mu.Unlock()
			continue
		}
		mm.mu.Lock()
		delete(mm.inflight, k)
		mm.mu.Unlock()
	}
	mm.mu.Lock()
	mm.inflight = map[rollupKey]*Increment{}
	mm.mu.Unlock()
	return firstErr
}

// halfUpDiv returns num/den rounded half up, for non-negative num and
// positive den.
func halfUpDiv(num, den *big.Int) *big.Int {
	// floor((2*num + den) / (2*den))
	n := new(big.Int).Lsh(num, 1)
	n.Add(n, den)
	d := new(big.Int).Lsh(den, 1)
	return n.Quo(n, d)
}

// dueMicros is what a rollup row owes in total. Unit pricing uses exact
// integer arithmetic so a large quantity cannot overflow int64.
func dueMicros(pricing string, quantity, accrued, unitPriceMicros, unitSize int64) int64 {
	if pricing == "cost" {
		return accrued
	}
	if quantity <= 0 || unitPriceMicros <= 0 || unitSize <= 0 {
		return 0
	}
	num := new(big.Int).Mul(big.NewInt(quantity), big.NewInt(unitPriceMicros))
	out := halfUpDiv(num, big.NewInt(unitSize))
	if !out.IsInt64() {
		return int64(^uint64(0) >> 1)
	}
	return out.Int64()
}

// PendingMicros is usage that has been recorded but not yet posted to the
// ledger: what a credit gate must subtract from the balance because kai-auth
// has not seen it. Org is the whole org's open rollups, User only that
// member's.
type Pending struct {
	Org  int64
	User int64
}

// PendingMicros reads the recorded-but-unbilled balance from the rollup.
func PendingMicros(ctx context.Context, db *sql.DB, orgID, userID string) (Pending, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT user_id, pricing, quantity - slice_offset_quantity, accrued_micros - slice_offset_micros,
			billed_quantity, billed_micros, unit_price_micros, unit_size
		FROM usage_rollup
		WHERE org_id=$1 AND (quantity - slice_offset_quantity > billed_quantity
			OR accrued_micros - slice_offset_micros > billed_micros)`, orgID)
	if err != nil {
		return Pending{}, err
	}
	defer rows.Close()
	var out Pending
	for rows.Next() {
		var user, pricing string
		var q, accrued, billedQ, billed, unitPrice, unitSize int64
		if err := rows.Scan(&user, &pricing, &q, &accrued, &billedQ, &billed, &unitPrice, &unitSize); err != nil {
			return Pending{}, err
		}
		if q < 0 {
			q = 0
		}
		if accrued < 0 {
			accrued = 0
		}
		left := dueMicros(pricing, q, accrued, unitPrice, unitSize) - billed
		if left <= 0 {
			continue
		}
		out.Org += left
		if userID != "" && user == userID {
			out.User += left
		}
	}
	return out, rows.Err()
}

// CreditGate is CreditGateForUser with this app's unflushed rollups counted
// as holds: the shared balance alone cannot see a day that has not closed.
// A member's pending usage also reduces their member budget's remaining.
func (m *Meter) CreditGate(ctx context.Context, orgID, userID string, heldMicros int64) (Credit, error) {
	pending, err := PendingMicros(ctx, m.DB, orgID, userID)
	if err != nil {
		return Credit{}, err
	}
	credit, err := m.Client.CreditGateForUser(ctx, orgID, userID, heldMicros+pending.Org)
	if err != nil {
		return Credit{}, err
	}
	if pending.User > 0 && credit.BudgetRemainingMicros != nil {
		left := *credit.BudgetRemainingMicros - pending.User
		credit.BudgetRemainingMicros = &left
		credit.Allowed = credit.AvailableMicros > 0 && left > 0
	}
	return credit, nil
}

// externalID is deterministic for a rollup row's posted position. The
// billed-quantity suffix lets a late event post a second, distinct line for
// the same day rather than being silently deduplicated against the first. A
// cost-priced row also carries the billed micros, because a late event can
// raise accrued cost while leaving the quantity (for example a provider
// correction with 0 extra units) unchanged.
func externalID(meter string, day time.Time, userID string, billedQuantityAfter, billedMicrosAfter int64, pricing string) string {
	who := userID
	if who == "" {
		who = "org"
	}
	base := fmt.Sprintf("usage:%s:%s:%s:%d", safeID(meter), day.UTC().Format("2006-01-02"), safeID(who), billedQuantityAfter)
	if pricing == "cost" {
		return fmt.Sprintf("%s:%d", base, billedMicrosAfter)
	}
	return base
}

func safeID(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return '_'
	}, s)
}

func formatMicrosUSD(micros int64) string {
	sign := ""
	if micros < 0 {
		sign, micros = "-", -micros
	}
	return fmt.Sprintf("%s$%d.%06d", sign, micros/1_000_000, micros%1_000_000)
}

func blendedMicros(due, quantity int64) int64 {
	if quantity <= 0 {
		return 0
	}
	num := new(big.Int).Mul(big.NewInt(due), big.NewInt(1_000_000))
	out := halfUpDiv(num, big.NewInt(quantity))
	if !out.IsInt64() {
		return int64(^uint64(0) >> 1)
	}
	return out.Int64()
}

func meterDescription(day time.Time, meter, unit string, quantity int64, pricing string, unitPrice, unitSize, due int64) string {
	window := day.UTC().Format("2006-01-02")
	if pricing == "cost" {
		blended := blendedMicros(due, quantity)
		return fmt.Sprintf("%s %s: %d %s at provider cost+markup (%s per 1M %s)",
			window, meter, quantity, unit, formatMicrosUSD(blended), unit)
	}
	return fmt.Sprintf("%s %s: %d %s @ %s / %d %s",
		window, meter, quantity, unit, formatMicrosUSD(unitPrice), unitSize, unit)
}

// closeRow closes one rollup row inside a transaction and enqueues the
// difference as a ledger outbox entry. Re-running it after a crash or a
// late event is safe: the row's billed position and the outbox row commit
// together, and the outbox external_id is idempotent in kai-auth.
func closeRow(ctx context.Context, tx *sql.Tx, orgID, userID, meter string, day time.Time) (bool, error) {
	var (
		quantity, accrued, billedQ, billed int64
		pricing, unit                      string
		unitSizeN                          int64
		priceVersion, ref                  string
		unitPrice                          int64
		offsetQ, offsetMicros              int64
	)
	err := tx.QueryRowContext(ctx, `
		SELECT quantity, accrued_micros, billed_quantity, billed_micros,
			pricing, unit, unit_price_micros, unit_size, price_version, ref,
			slice_offset_quantity, slice_offset_micros
		FROM usage_rollup
		WHERE org_id=$1 AND user_id=$2 AND meter=$3 AND day=$4
		FOR UPDATE`, orgID, userID, meter, day).Scan(
		&quantity, &accrued, &billedQ, &billed, &pricing, &unit, &unitPrice, &unitSizeN, &priceVersion, &ref,
		&offsetQ, &offsetMicros)
	if err != nil {
		return false, err
	}
	quantity -= offsetQ
	if quantity < 0 {
		quantity = 0
	}
	accrued -= offsetMicros
	if accrued < 0 {
		accrued = 0
	}
	due := dueMicros(pricing, quantity, accrued, unitPrice, unitSizeN)
	delta := due - billed
	if quantity <= billedQ && delta <= 0 {
		return false, nil
	}
	if delta <= 0 {
		// Quantity grew but the rounded charge did not; advance the position
		// without a zero-amount ledger line.
		_, err = tx.ExecContext(ctx, `UPDATE usage_rollup SET billed_quantity=$1, billed_micros=$2, updated_at=now()
			WHERE org_id=$3 AND user_id=$4 AND meter=$5 AND day=$6`,
			quantity, due, orgID, userID, meter, day)
		return false, err
	}
	extID := externalID(meter, day, userID, quantity, due, pricing)
	meta := map[string]any{
		"meter":             meter,
		"window":            day.UTC().Format("2006-01-02"),
		"quantity":          quantity,
		"delta_quantity":    quantity - billedQ,
		"unit":              unit,
		"pricing":           pricing,
		"unit_price_micros": unitPrice,
		"unit_size":         unitSizeN,
		"price_version":     priceVersion,
		"billed_micros":     due,
		"accrued_micros":    accrued,
	}
	if ref != "" {
		meta["ref"] = ref
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return false, err
	}
	desc := meterDescription(day, meter, unit, quantity, pricing, unitPrice, unitSizeN, due)
	if len(desc) > 500 {
		desc = desc[:500]
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ledger_outbox(org_id, user_id, kind, amount_micros, external_id, description, meta)
		VALUES($1,$2,'usage',$3,$4,$5,$6::jsonb)
		ON CONFLICT (org_id, external_id) DO NOTHING`,
		orgID, userID, -delta, extID, desc, string(rawMeta)); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE usage_rollup SET billed_quantity=$1, billed_micros=$2, updated_at=now()
		WHERE org_id=$3 AND user_id=$4 AND meter=$5 AND day=$6`,
		quantity, due, orgID, userID, meter, day); err != nil {
		return false, err
	}
	return true, nil
}

// CloseDue closes every day on or before through whose rollup has unbilled
// usage. The caller runs it on a schedule (after UTC midnight, and more
// often for late events); closing is incremental, so calling it every minute
// only posts a line when there is something new to bill.
func (m *Meter) CloseDue(ctx context.Context, through time.Time) (int, error) {
	last := through.UTC()
	last = time.Date(last.Year(), last.Month(), last.Day(), 0, 0, 0, 0, time.UTC)
	rows, err := m.DB.QueryContext(ctx, `
		SELECT org_id, user_id, meter, day FROM usage_rollup
		WHERE day <= $1 AND (quantity - slice_offset_quantity > billed_quantity
			OR accrued_micros - slice_offset_micros > billed_micros)
		ORDER BY day, org_id, user_id, meter`, last)
	if err != nil {
		return 0, err
	}
	type dueRow struct {
		org, user, meter string
		day              time.Time
	}
	var due []dueRow
	for rows.Next() {
		var r dueRow
		if err := rows.Scan(&r.org, &r.user, &r.meter, &r.day); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	closed := 0
	for _, r := range due {
		tx, err := m.DB.BeginTx(ctx, nil)
		if err != nil {
			return closed, err
		}
		did, err := closeRow(ctx, tx, r.org, r.user, r.meter, r.day)
		if err != nil {
			_ = tx.Rollback()
			return closed, err
		}
		if err := tx.Commit(); err != nil {
			return closed, err
		}
		if did {
			closed++
		}
	}
	return closed, nil
}

// CloseThrough returns the latest UTC day a close may cover at now after
// waiting grace past each day's end: only finished days whose grace has
// elapsed are eligible. A grace of zero closes yesterday from 00:00 UTC on.
func CloseThrough(now time.Time, grace time.Duration) time.Time {
	if grace < 0 {
		grace = 0
	}
	t := now.UTC().Add(-grace)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return day.AddDate(0, 0, -1)
}

// CloseWithGrace calls CloseDue with the through date CloseThrough computes,
// so a scheduler can run every minute without closing a day before its grace.
func (m *Meter) CloseWithGrace(ctx context.Context, now time.Time, grace time.Duration) (int, error) {
	return m.CloseDue(ctx, CloseThrough(now, grace))
}
