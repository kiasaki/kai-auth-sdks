package kaiauth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// SlicePost is one app snapshot of a daily usage slice sent to
// POST /v1/ledger/slices. AmountMicros is the slice total (zero or negative),
// never a delta.
type SlicePost struct {
	OrgID           string         `json:"org_id"`
	UserID          string         `json:"user_id,omitempty"`
	Day             string         `json:"day"`
	Meter           string         `json:"meter"`
	Quantity        int64          `json:"quantity"`
	AmountMicros    int64          `json:"amount_micros"`
	Unit            string         `json:"unit,omitempty"`
	Pricing         string         `json:"pricing,omitempty"`
	UnitPriceMicros int64          `json:"unit_price_micros,omitempty"`
	UnitSize        int64          `json:"unit_size,omitempty"`
	Final           bool           `json:"final"`
	Revise          bool           `json:"revise,omitempty"`
	ObservedAt      time.Time      `json:"observed_at,omitempty"`
	Meta            map[string]any `json:"meta,omitempty"`
}

// SliceResult is kai-auth's answer to a slice post.
type SliceResult struct {
	Entry         LedgerEntry `json:"slice"`
	Applied       bool        `json:"applied"`
	BalanceMicros int64       `json:"balance_micros"`
	Revision      int         `json:"revision"`
	Finalized     bool        `json:"finalized"`
}

// PostLedgerSlice replaces one daily usage slice snapshot. It is idempotent on
// the snapshot; a finalized slice rejects a changed snapshot unless Revise is
// true.
func (c *Client) PostLedgerSlice(ctx context.Context, p SlicePost) (SliceResult, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return SliceResult{}, err
	}
	path := "/v1/ledger/slices"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Issuer+path, bytes.NewReader(raw))
	if err != nil {
		return SliceResult{}, err
	}
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return SliceResult{}, fmt.Errorf("kaiauth: %s: %w", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return SliceResult{}, err
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return SliceResult{}, fmt.Errorf("kaiauth: %s answered %d: %s", path, res.StatusCode, strings.TrimSpace(string(body)))
	}
	var result SliceResult
	if err := json.Unmarshal(body, &result); err != nil {
		return SliceResult{}, err
	}
	c.ForgetCredit(p.OrgID)
	return result, nil
}

type sliceBackoff struct {
	until time.Time
}

func sliceBackoffDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 7 {
		attempt = 7
	}
	return time.Duration(1<<uint(attempt-1)) * 30 * time.Second
}

// PublishDueSlices sends a snapshot of every changed open rollup once per UTC
// hour and finalizes each day after grace. Late usage on a finalized day is
// published as a revised final snapshot on the same hourly cadence. A failed
// send backs off in memory; the local billed position is only advanced after
// kai-auth accepted the snapshot.
func (m *Meter) PublishDueSlices(ctx context.Context, now time.Time, grace time.Duration) (posted, finalized int, err error) {
	if m.Client == nil {
		return 0, 0, errors.New("kaiauth: meter client is required to publish slices")
	}
	now = now.UTC()
	through := CloseThrough(now, grace)
	rows, err := m.DB.QueryContext(ctx, `
		SELECT org_id, user_id, meter, day, quantity, accrued_micros, billed_quantity, billed_micros,
			pricing, unit, unit_price_micros, unit_size, price_version, ref,
			slice_finalized, updated_at, slice_offset_quantity, slice_offset_micros
		FROM usage_rollup
		WHERE (quantity - slice_offset_quantity > billed_quantity
		       OR accrued_micros - slice_offset_micros > billed_micros
		       OR (day <= $1 AND NOT slice_finalized))
			AND (
				(day <= $1 AND NOT slice_finalized)
				OR slice_posted_at IS NULL
				OR date_trunc('hour', slice_posted_at AT TIME ZONE 'UTC') < date_trunc('hour', $2::timestamptz AT TIME ZONE 'UTC')
			)
		ORDER BY day, org_id, user_id, meter
		LIMIT 500`, through, now)
	if err != nil {
		return 0, 0, err
	}
	type dueRow struct {
		org, user, meter, pricing, unit, priceVersion, ref string
		day                                                time.Time
		quantity, accrued, billedQ, billed                 int64
		unitPrice, unitSize                                int64
		finalized                                          bool
		updatedAt                                          time.Time
		offsetQ, offsetMicros                              int64
	}
	var due []dueRow
	for rows.Next() {
		var r dueRow
		if err := rows.Scan(&r.org, &r.user, &r.meter, &r.day, &r.quantity, &r.accrued, &r.billedQ, &r.billed,
			&r.pricing, &r.unit, &r.unitPrice, &r.unitSize, &r.priceVersion, &r.ref,
			&r.finalized, &r.updatedAt, &r.offsetQ, &r.offsetMicros); err != nil {
			rows.Close()
			return 0, 0, err
		}
		due = append(due, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	var firstErr error
	for _, r := range due {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		key := r.org + "\x00" + r.user + "\x00" + r.meter + "\x00" + r.day.UTC().Format("2006-01-02")
		m.sliceMu.Lock()
		if bo, ok := m.sliceFail[key]; ok && now.Before(bo.until) {
			m.sliceMu.Unlock()
			continue
		}
		attempts := m.failAttempts[key]
		m.sliceMu.Unlock()
		effectiveQuantity := r.quantity - r.offsetQ
		if effectiveQuantity < 0 {
			effectiveQuantity = 0
		}
		effectiveAccrued := r.accrued - r.offsetMicros
		if effectiveAccrued < 0 {
			effectiveAccrued = 0
		}
		due := dueMicros(r.pricing, effectiveQuantity, effectiveAccrued, r.unitPrice, r.unitSize)
		final := !r.day.After(through)
		if effectiveQuantity <= 0 && due <= 0 {
			if final && !r.finalized {
				if _, uerr := m.DB.ExecContext(ctx, `UPDATE usage_rollup SET slice_finalized=true
					WHERE org_id=$1 AND user_id=$2 AND meter=$3 AND day=$4 AND updated_at=$5`,
					r.org, r.user, r.meter, r.day, r.updatedAt); uerr == nil {
					finalized++
				}
			}
			continue
		}
		meta := map[string]any{}
		if r.priceVersion != "" {
			meta["price_version"] = r.priceVersion
		}
		if r.ref != "" {
			meta["ref"] = r.ref
		}
		res, sendErr := m.Client.PostLedgerSlice(ctx, SlicePost{
			OrgID: r.org, UserID: r.user, Day: r.day.UTC().Format("2006-01-02"), Meter: r.meter,
			Quantity: effectiveQuantity, AmountMicros: -due, Unit: r.unit, Pricing: r.pricing,
			UnitPriceMicros: r.unitPrice, UnitSize: r.unitSize, Final: final, Revise: final,
			ObservedAt: r.updatedAt.UTC(), Meta: meta,
		})
		if sendErr != nil {
			if firstErr == nil {
				firstErr = sendErr
			}
			m.sliceMu.Lock()
			if m.sliceFail == nil {
				m.sliceFail = map[string]sliceBackoff{}
			}
			if m.failAttempts == nil {
				m.failAttempts = map[string]int{}
			}
			attempts++
			m.failAttempts[key] = attempts
			m.sliceFail[key] = sliceBackoff{until: now.Add(sliceBackoffDelay(attempts))}
			m.sliceMu.Unlock()
			continue
		}
		m.sliceMu.Lock()
		delete(m.sliceFail, key)
		delete(m.failAttempts, key)
		m.sliceMu.Unlock()
		var finalizedNow bool
		uerr := m.DB.QueryRowContext(ctx, `UPDATE usage_rollup
			SET billed_quantity=GREATEST(billed_quantity,$1),
				billed_micros=GREATEST(billed_micros,$2),
				slice_posted_at=$3,
				slice_finalized = slice_finalized OR (updated_at=$9 AND $4)
			WHERE org_id=$5 AND user_id=$6 AND meter=$7 AND day=$8
				AND slice_offset_quantity=$10 AND slice_offset_micros=$11
			RETURNING slice_finalized`,
			effectiveQuantity, due, now, final, r.org, r.user, r.meter, r.day, r.updatedAt, r.offsetQ, r.offsetMicros).Scan(&finalizedNow)
		if errors.Is(uerr, sql.ErrNoRows) {
			continue
		}
		if uerr != nil {
			if firstErr == nil {
				firstErr = uerr
			}
			continue
		}
		posted++
		if final && !r.finalized && finalizedNow && res.Finalized {
			finalized++
		}
	}
	return posted, finalized, firstErr
}

// SliceOutboxSchema is the app-side daily chunk outbox used by apps whose
// charges are event rows (CI jobs, reviews). Each transaction adds its metered
// quantity and amount to the day's slice; the worker publishes hourly snapshots
// and a final snapshot after grace.
const SliceOutboxSchema = `
CREATE TABLE IF NOT EXISTS ledger_slice_outbox (
	org_id text NOT NULL,
	user_id text NOT NULL DEFAULT '',
	meter text NOT NULL,
	day date NOT NULL,
	quantity bigint NOT NULL DEFAULT 0,
	amount_micros bigint NOT NULL DEFAULT 0,
	unit text NOT NULL DEFAULT '',
	pricing text NOT NULL DEFAULT 'cost',
	unit_price_micros bigint NOT NULL DEFAULT 0,
	unit_size bigint NOT NULL DEFAULT 1,
	posted_quantity bigint NOT NULL DEFAULT 0,
	posted_amount_micros bigint NOT NULL DEFAULT 0,
	finalized boolean NOT NULL DEFAULT false,
	posted_at timestamptz,
	attempts int NOT NULL DEFAULT 0,
	next_attempt_at timestamptz NOT NULL DEFAULT now(),
	last_error text NOT NULL DEFAULT '',
	updated_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (org_id, user_id, meter, day)
);
CREATE INDEX IF NOT EXISTS ledger_slice_outbox_due ON ledger_slice_outbox(day)
	WHERE quantity > posted_quantity OR amount_micros < posted_amount_micros;
`

// SliceUsage is one event's metered addition to a day's slice.
type SliceUsage struct {
	OrgID           string
	UserID          string
	Day             time.Time
	Meter           string
	Quantity        int64
	AmountMicros    int64 // zero or negative billed amount
	Unit            string
	Pricing         string
	UnitPriceMicros int64
	UnitSize        int64
}

// AddSliceOutboxUsage adds an event's usage to its daily slice in the
// caller's transaction. The product row and the slice increment commit
// together; the worker publishes the snapshot later.
func AddSliceOutboxUsage(ctx context.Context, exec Execer, u SliceUsage) error {
	if strings.TrimSpace(u.OrgID) == "" || strings.TrimSpace(u.Meter) == "" {
		return errors.New("kaiauth: slice usage needs an org and meter")
	}
	if u.Day.IsZero() {
		return errors.New("kaiauth: slice usage needs a day")
	}
	if u.Quantity < 0 || u.AmountMicros > 0 || (u.Quantity == 0 && u.AmountMicros == 0) {
		return errors.New("kaiauth: slice usage quantity must be non-negative and amount non-positive")
	}
	pricing := strings.TrimSpace(u.Pricing)
	if pricing == "" {
		pricing = "cost"
	}
	if pricing != "unit" && pricing != "cost" {
		return errors.New("kaiauth: slice usage pricing must be unit or cost")
	}
	unitSize := u.UnitSize
	if unitSize <= 0 {
		unitSize = 1
	}
	d := u.Day.UTC()
	day := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
	_, err := exec.ExecContext(ctx, `
		INSERT INTO ledger_slice_outbox(
			org_id, user_id, meter, day, quantity, amount_micros,
			unit, pricing, unit_price_micros, unit_size
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (org_id, user_id, meter, day) DO UPDATE SET
			quantity = ledger_slice_outbox.quantity + EXCLUDED.quantity,
			amount_micros = ledger_slice_outbox.amount_micros + EXCLUDED.amount_micros,
			finalized = false,
			updated_at = now(),
			next_attempt_at = LEAST(ledger_slice_outbox.next_attempt_at, now())`,
		u.OrgID, u.UserID, u.Meter, day, u.Quantity, u.AmountMicros,
		u.Unit, pricing, u.UnitPriceMicros, unitSize)
	return err
}

// PublishSliceOutbox sends hourly snapshots for ledger_slice_outbox rows and
// finalizes each day after grace. A failed row backs off without stopping the
// rest of the batch.
func PublishSliceOutbox(ctx context.Context, db *sql.DB, client *Client, now time.Time, grace time.Duration) (posted, finalized int, err error) {
	if client == nil {
		return 0, 0, errors.New("kaiauth: client is required to publish slices")
	}
	now = now.UTC()
	through := CloseThrough(now, grace)
	rows, err := db.QueryContext(ctx, `
		SELECT org_id, user_id, meter, day, quantity, amount_micros,
			unit, pricing, unit_price_micros, unit_size,
			posted_quantity, posted_amount_micros, finalized, updated_at
		FROM ledger_slice_outbox
		WHERE (quantity > posted_quantity OR amount_micros < posted_amount_micros OR (day <= $1 AND NOT finalized))
			AND (
				(day <= $1 AND NOT finalized)
				OR posted_at IS NULL
				OR date_trunc('hour', posted_at AT TIME ZONE 'UTC') < date_trunc('hour', $2::timestamptz AT TIME ZONE 'UTC')
			)
			AND next_attempt_at <= $2
		ORDER BY day, org_id, user_id, meter
		LIMIT 500`, through, now)
	if err != nil {
		return 0, 0, err
	}
	type dueRow struct {
		org, user, meter, unit, pricing string
		day                             time.Time
		quantity, amount                int64
		unitPrice, unitSize             int64
		postedQ, postedAmount           int64
		finalized                       bool
		updatedAt                       time.Time
	}
	var due []dueRow
	for rows.Next() {
		var r dueRow
		if err := rows.Scan(&r.org, &r.user, &r.meter, &r.day, &r.quantity, &r.amount,
			&r.unit, &r.pricing, &r.unitPrice, &r.unitSize,
			&r.postedQ, &r.postedAmount, &r.finalized, &r.updatedAt); err != nil {
			rows.Close()
			return 0, 0, err
		}
		due = append(due, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	var firstErr error
	for _, r := range due {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		final := !r.day.After(through)
		_, sendErr := client.PostLedgerSlice(ctx, SlicePost{
			OrgID: r.org, UserID: r.user, Day: r.day.UTC().Format("2006-01-02"), Meter: r.meter,
			Quantity: r.quantity, AmountMicros: r.amount, Unit: r.unit, Pricing: r.pricing,
			UnitPriceMicros: r.unitPrice, UnitSize: r.unitSize, Final: final, Revise: final,
			ObservedAt: r.updatedAt.UTC(), Meta: map[string]any{"source": "slice_outbox"},
		})
		if sendErr != nil {
			if firstErr == nil {
				firstErr = sendErr
			}
			var attempts int
			_ = db.QueryRowContext(ctx, `SELECT attempts FROM ledger_slice_outbox
				WHERE org_id=$1 AND user_id=$2 AND meter=$3 AND day=$4`, r.org, r.user, r.meter, r.day).Scan(&attempts)
			attempts++
			backoff := sliceBackoffDelay(attempts)
			if backoff > 10*time.Minute {
				backoff = 10 * time.Minute
			}
			_, _ = db.ExecContext(ctx, `UPDATE ledger_slice_outbox
				SET attempts=attempts+1, next_attempt_at=$5, last_error=$6
				WHERE org_id=$1 AND user_id=$2 AND meter=$3 AND day=$4`,
				r.org, r.user, r.meter, r.day, now.Add(backoff), sendErr.Error())
			continue
		}
		var finalizedNow bool
		uerr := db.QueryRowContext(ctx, `UPDATE ledger_slice_outbox SET
			posted_quantity=GREATEST(posted_quantity,$5),
			posted_amount_micros=LEAST(posted_amount_micros,$6),
			finalized = finalized OR (updated_at=$9 AND $7),
			posted_at=$8, attempts=0, last_error=''
			WHERE org_id=$1 AND user_id=$2 AND meter=$3 AND day=$4
			RETURNING finalized`,
			r.org, r.user, r.meter, r.day, r.quantity, r.amount, final, now, r.updatedAt).Scan(&finalizedNow)
		if errors.Is(uerr, sql.ErrNoRows) {
			continue
		}
		if uerr != nil {
			if firstErr == nil {
				firstErr = uerr
			}
			continue
		}
		posted++
		if final && !r.finalized && finalizedNow {
			finalized++
		}
	}
	return posted, finalized, firstErr
}

// SliceOutboxPending is how many slice outbox rows still differ from their
// posted position or await finalization.
func SliceOutboxPending(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM ledger_slice_outbox
		WHERE quantity > posted_quantity OR amount_micros < posted_amount_micros OR NOT finalized`).Scan(&n)
	return n, err
}
