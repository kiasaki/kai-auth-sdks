package kaiauth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// OutboxSchema is the app-side ledger_outbox table. Run it as one of the app's
// migrations when the app charges through kai-auth.
const OutboxSchema = `
CREATE TABLE IF NOT EXISTS ledger_outbox (
	id bigserial PRIMARY KEY,
	org_id text NOT NULL,
	user_id text NOT NULL DEFAULT '',
	kind text NOT NULL,
	amount_micros bigint NOT NULL,
	external_id text NOT NULL,
	description text NOT NULL DEFAULT '',
	meta jsonb NOT NULL DEFAULT '{}'::jsonb,
	attempts int NOT NULL DEFAULT 0,
	next_attempt_at timestamptz NOT NULL DEFAULT now(),
	last_error text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	sent_at timestamptz,
	UNIQUE (org_id, external_id)
);
CREATE INDEX IF NOT EXISTS ledger_outbox_pending ON ledger_outbox(next_attempt_at, id) WHERE sent_at IS NULL;
`

// OutboxEntry is one usage charge an app writes in the same transaction as
// the product row it pays for.
type OutboxEntry struct {
	OrgID           string
	UserID          string
	Kind            string
	AmountMicros    int64
	ExternalID      string
	Description     string
	Meta            map[string]any
	Quantity        int64
	Unit            string
	UnitPriceMicros int64
	UnitSize        int64
	Pricing         string
}

// Execer is the piece of *sql.DB, *sql.Tx or *sqlx.Tx that EnqueueOutbox
// needs. Passing the product transaction is the point: usage and the product
// write commit together.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// EnqueueOutbox inserts a pending ledger entry. A duplicate external_id for
// the same org is ignored: the caller retried the same finished work.
func EnqueueOutbox(ctx context.Context, exec Execer, entry OutboxEntry) error {
	if entry.OrgID == "" || entry.ExternalID == "" || entry.Kind == "" {
		return errors.New("kaiauth: outbox entry needs org, kind and external id")
	}
	meta := make(map[string]any, len(entry.Meta)+5)
	for k, v := range entry.Meta {
		meta[k] = v
	}
	// The outbox table predates metered lines, so meter fields ride in meta
	// (which every deployed app already has) and FlushOutbox lifts them into
	// the ledger post. No app table migration is needed to upgrade the SDK.
	if entry.Quantity != 0 || entry.Unit != "" || entry.UnitPriceMicros != 0 || entry.UnitSize != 0 || entry.Pricing != "" {
		meta["quantity"] = entry.Quantity
		meta["unit"] = entry.Unit
		meta["unit_price_micros"] = entry.UnitPriceMicros
		unitSize := entry.UnitSize
		if unitSize == 0 {
			unitSize = 1
		}
		meta["unit_size"] = unitSize
		pricing := entry.Pricing
		if pricing == "" {
			pricing = "unit"
		}
		meta["pricing"] = pricing
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("kaiauth: outbox meta: %w", err)
	}
	_, err = exec.ExecContext(ctx, `
		INSERT INTO ledger_outbox(org_id, user_id, kind, amount_micros, external_id, description, meta)
		VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)
		ON CONFLICT (org_id, external_id) DO NOTHING`,
		entry.OrgID, entry.UserID, entry.Kind, entry.AmountMicros, entry.ExternalID, entry.Description, string(rawMeta))
	return err
}

// meterFieldsFromMeta lifts a metered line's quantity and price out of meta into
// the top-level ledger post fields kai-auth stores on the entry.
func meterFieldsFromMeta(p *LedgerPost) {
	intField := func(key string) (int64, bool) {
		switch v := p.Meta[key].(type) {
		case json.Number:
			n, err := v.Int64()
			return n, err == nil
		case float64:
			return int64(v), true
		}
		return 0, false
	}
	if v, ok := intField("quantity"); ok {
		p.Quantity = v
	}
	if v, ok := p.Meta["unit"].(string); ok {
		p.Unit = v
	}
	if v, ok := intField("unit_price_micros"); ok {
		p.UnitPriceMicros = v
	}
	if v, ok := intField("unit_size"); ok {
		p.UnitSize = v
	}
	if v, ok := p.Meta["pricing"].(string); ok {
		p.Pricing = v
	}
}

// OutboxBacklog is how many unsent ledger entries the app still holds.
func OutboxBacklog(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM ledger_outbox WHERE sent_at IS NULL`).Scan(&n)
	return n, err
}

// FlushOutbox tries to send up to batch pending entries. A failed entry backs
// off and does not stop the rest of the batch. Because PostLedger is
// idempotent on (org, app, external_id), a crash between the send and the
// sent_at update only causes a harmless replay.
func FlushOutbox(ctx context.Context, db *sql.DB, client *Client, batch int) (sent int, err error) {
	if batch <= 0 {
		batch = 100
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, org_id, user_id, kind, amount_micros, external_id, description, meta
		FROM ledger_outbox
		WHERE sent_at IS NULL AND next_attempt_at <= now()
		ORDER BY id
		LIMIT $1`, batch)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type pending struct {
		id    int64
		entry LedgerPost
	}
	var todo []pending
	for rows.Next() {
		var p pending
		var metaRaw []byte
		if err := rows.Scan(&p.id, &p.entry.OrgID, &p.entry.UserID, &p.entry.Kind, &p.entry.AmountMicros,
			&p.entry.ExternalID, &p.entry.Description, &metaRaw); err != nil {
			return sent, err
		}
		if len(metaRaw) > 0 {
			dec := json.NewDecoder(bytes.NewReader(metaRaw))
			dec.UseNumber()
			_ = dec.Decode(&p.entry.Meta)
			meterFieldsFromMeta(&p.entry)
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return sent, err
	}
	rows.Close()
	for _, item := range todo {
		if _, err := client.PostLedger(ctx, item.entry); err != nil {
			backoff := time.Duration(1<<int(item.id%7)) * time.Second
			_, _ = db.ExecContext(ctx, `
				UPDATE ledger_outbox
				SET attempts=attempts+1, next_attempt_at=now()+$2::interval, last_error=$3
				WHERE id=$1 AND sent_at IS NULL`, item.id, fmt.Sprintf("%d seconds", int(backoff.Seconds())), err.Error())
			continue
		}
		if _, err := db.ExecContext(ctx, `UPDATE ledger_outbox SET sent_at=now(), last_error='' WHERE id=$1 AND sent_at IS NULL`, item.id); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}
