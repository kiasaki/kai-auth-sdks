package kaiauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDueMicrosRoundsHalfUpAndSurvivesLargeQuantities(t *testing.T) {
	cases := []struct {
		name       string
		q, p, size int64
		want       int64
	}{
		{"exact request price", 25_300, 10, 1, 253_000},
		{"per million", 25_300, 10_000_000, 1_000_000, 253_000},
		{"per 5000 requests", 25_300, 1_000_000, 5_000, 5_060_000},
		{"round down", 1, 49, 100, 0},
		{"round half up", 1, 50, 100, 1},
		{"round up", 1, 51, 100, 1},
		{"zero quantity", 0, 10_000_000, 1_000_000, 0},
		{"no overflow", 4_000_000_000_000, 10_000_000, 1_000_000, 40_000_000_000_000},
		{"bytes at half dollar per gib", 3_000_000_000, 500_000, 1 << 30, 1_396_984},
	}
	for _, tc := range cases {
		if got := dueMicros("unit", tc.q, 0, tc.p, tc.size); got != tc.want {
			t.Errorf("%s: dueMicros(%d, %d, %d) = %d, want %d", tc.name, tc.q, tc.p, tc.size, got, tc.want)
		}
	}
	if got := dueMicros("cost", 1000, 1234, 0, 1); got != 1234 {
		t.Errorf("cost pricing = %d, want accrued 1234", got)
	}
}

func TestExternalIDIsDeterministicAndRevisionsDiffer(t *testing.T) {
	day := time.Date(2026, 12, 17, 13, 45, 0, 0, time.UTC)
	a := externalID("requests", day, "", 25_300, 253_000, "unit")
	b := externalID("requests", day, "", 25_300, 253_000, "unit")
	c := externalID("requests", day, "", 25_400, 254_000, "unit")
	d := externalID("tools_calls", day, "", 25_300, 253_000, "unit")
	if a != b {
		t.Fatalf("external id is not deterministic: %q vs %q", a, b)
	}
	if a == c || a == d {
		t.Fatalf("distinct closes collided: %q %q %q", a, c, d)
	}
	if a != "usage:requests:2026-12-17:org:25300" {
		t.Fatalf("external id = %q", a)
	}
	if got := externalID("tools_calls", day, "member:7", 3, 5, "unit"); got != "usage:tools_calls:2026-12-17:member_7:3" {
		t.Fatalf("member external id = %q", got)
	}
	// A cost row can accrue more micros without more quantity; the suffix keeps
	// the two posts distinct.
	costA := externalID("inference", day, "", 500, 625, "cost")
	costB := externalID("inference", day, "", 500, 650, "cost")
	if costA == costB || costA != "usage:inference:2026-12-17:org:500:625" {
		t.Fatalf("cost external ids = %q / %q", costA, costB)
	}
}

type captureExec struct {
	args [][]any
	err  error
}

func (c *captureExec) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if c.err != nil {
		return nil, c.err
	}
	c.args = append(c.args, args)
	return staticResult{}, nil
}

type staticResult struct{}

func (staticResult) LastInsertId() (int64, error) { return 0, nil }
func (staticResult) RowsAffected() (int64, error) { return 1, nil }

func TestMemoryMeterFlushesAggregatedUpsertsAndRestoresOnError(t *testing.T) {
	m := &Meter{Prices: PriceCatalog{
		"requests":    {Meter: "requests", Unit: "request", Pricing: "unit", UnitPriceMicros: 10_000_000, UnitSize: 1_000_000, PriceVersion: "2026-12-01"},
		"tools_calls": {Meter: "tools_calls", Unit: "call", Pricing: "unit", UnitPriceMicros: 5_000, UnitSize: 1, PriceVersion: "2026-12-01"},
		"inference":   {Meter: "inference", Unit: "token", Pricing: "cost"},
	}}
	mm := NewMemoryMeter(m)
	day := time.Date(2026, 12, 17, 23, 59, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := mm.Add(Increment{OrgID: "org-1", Meter: "requests", Day: day, Quantity: 100}); err != nil {
			t.Fatal(err)
		}
	}
	if err := mm.Add(Increment{OrgID: "org-1", UserID: "u-1", Meter: "inference", Day: day, Quantity: 500, AccruedMicros: 625}); err != nil {
		t.Fatal(err)
	}
	if err := mm.Add(Increment{OrgID: "org-1", Meter: "requests", Day: day.Add(24 * time.Hour), Quantity: 7}); err != nil {
		t.Fatal(err)
	}
	if mm.Pending() != 5 {
		t.Fatalf("pending = %d, want 5 added increments", mm.Pending())
	}
	ctx := context.Background()
	failing := &captureExec{err: errors.New("db down")}
	if err := mm.Flush(ctx, failing); err == nil {
		t.Fatal("flush against a failing db must report the error")
	}
	if mm.Pending() != 3 {
		t.Fatalf("pending after failed flush = %d, want the 3 aggregated rows restored", mm.Pending())
	}
	ok := &captureExec{}
	if err := mm.Flush(ctx, ok); err != nil {
		t.Fatal(err)
	}
	if mm.Pending() != 0 {
		t.Fatalf("pending after flush = %d, want 0", mm.Pending())
	}
	if len(ok.args) != 3 {
		t.Fatalf("executed %d upserts, want 3 (one per org/user/meter/day)", len(ok.args))
	}
	// First row is 2026-12-17 org-1 '' requests: 300 buffered as one 300 upsert.
	first := ok.args[0]
	if first[0] != "org-1" || first[1] != "" || first[2] != "requests" || first[4].(int64) != 300 {
		t.Fatalf("first upsert args = %#v", first)
	}
	if got := first[3].(time.Time); got.Format("2006-01-02") != "2026-12-17" {
		t.Fatalf("day arg = %v", got)
	}
	if first[6] != "unit" || first[7] != "request" || first[8].(int64) != 10_000_000 || first[9].(int64) != 1_000_000 {
		t.Fatalf("price snapshot args = %#v", first[6:11])
	}
	// The cost-priced row carries its accrued micros.
	costRow := ok.args[1]
	if costRow[2] != "inference" || costRow[5].(int64) != 625 {
		t.Fatalf("cost row args = %#v", costRow)
	}
}

func TestMeterAddRefusesUnknownMeterAndNegative(t *testing.T) {
	m := &Meter{Prices: PriceCatalog{}}
	exec := &captureExec{}
	if err := m.Add(context.Background(), exec, Increment{OrgID: "o", Meter: "requests", Quantity: 1, Day: time.Now()}); err == nil || !strings.Contains(err.Error(), "no price") {
		t.Fatalf("unknown meter err = %v", err)
	}
	m.Prices["requests"] = Price{Meter: "requests", Unit: "request", UnitPriceMicros: 1}
	if err := m.Add(context.Background(), exec, Increment{OrgID: "o", Meter: "requests", Quantity: -1, Day: time.Now()}); err == nil {
		t.Fatal("negative quantity must be refused")
	}
	if err := m.Add(context.Background(), exec, Increment{OrgID: "o", Meter: "requests", Day: time.Now()}); err == nil {
		t.Fatal("empty increment must be refused")
	}
}

func TestMeterDescription(t *testing.T) {
	day := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	got := meterDescription(day, "requests", "request", 25_300, "unit", 10_000_000, 1_000_000, 253_000)
	if got != "2026-12-17 requests: 25300 request @ $10.000000 / 1000000 request" {
		t.Fatalf("description = %q", got)
	}
	got = meterDescription(day, "inference", "token", 2_000_000, "cost", 0, 1, 2_500_000)
	if got != "2026-12-17 inference: 2000000 token at provider cost+markup ($1.250000 per 1M token)" {
		t.Fatalf("cost description = %q", got)
	}
}

func TestCloseThroughWaitsForDailyGrace(t *testing.T) {
	cases := []struct {
		now   time.Time
		grace time.Duration
		want  string
	}{
		{time.Date(2026, 12, 18, 0, 5, 0, 0, time.UTC), 15 * time.Minute, "2026-12-16"},
		{time.Date(2026, 12, 18, 0, 15, 0, 0, time.UTC), 15 * time.Minute, "2026-12-17"},
		{time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC), 15 * time.Minute, "2026-12-17"},
		{time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), 0, "2026-12-17"},
	}
	for _, tc := range cases {
		if got := CloseThrough(tc.now, tc.grace).Format("2006-01-02"); got != tc.want {
			t.Errorf("CloseThrough(%s, %s) = %s, want %s", tc.now, tc.grace, got, tc.want)
		}
	}
	// A local-time offset is read in UTC, not in the caller's zone.
	loc := time.FixedZone("UTC-5", -5*3600)
	if got := CloseThrough(time.Date(2026, 12, 17, 20, 30, 0, 0, loc), 15*time.Minute).Format("2006-01-02"); got != "2026-12-17" {
		t.Errorf("local-time through = %s, want 2026-12-17 (01:30 UTC on the 18th)", got)
	}
}

type pricingServer struct {
	mu    sync.Mutex
	items []Price
	calls int
	auth  bool
}

func (s *pricingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/v1/pricing" {
		http.NotFound(w, r)
		return
	}
	id, secret, ok := r.BasicAuth()
	s.mu.Lock()
	s.calls++
	s.auth = ok && id == "app" && secret == "secret"
	items := s.items
	s.mu.Unlock()
	if !s.auth {
		http.Error(w, "bad auth", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}

func TestPricingIsCachedPerClientAndBoundToTTL(t *testing.T) {
	srv := &pricingServer{items: []Price{
		{Meter: "request", Unit: "request", Pricing: "unit", UnitPriceMicros: 1_000_000, UnitSize: 5_000, PriceVersion: "2026-12-18"},
		{Meter: "inference", Unit: "token", Pricing: "cost", PriceVersion: "2026-12-18"},
	}}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	client, err := New(Config{
		Issuer: ts.URL, ClientID: "app", ClientSecret: "secret",
		PublicURL: "https://app.example.test", Secret: "0123456789abcdef0123456789abcdef", DB: &sql.DB{},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }
	ctx := context.Background()

	catalog, err := client.Pricing(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !srv.auth {
		t.Fatal("pricing request did not use the client basic credentials")
	}
	if catalog["request"].UnitSize != 5_000 || catalog["inference"].Pricing != "cost" || catalog["inference"].UnitSize != 1 {
		t.Fatalf("catalog = %+v", catalog)
	}
	// Mutating the returned catalog does not poison the cache.
	delete(catalog, "request")
	again, err := client.Pricing(ctx)
	if err != nil || again["request"].Meter != "request" {
		t.Fatalf("second catalog = %+v err=%v", again, err)
	}
	srv.mu.Lock()
	if srv.calls != 1 {
		t.Fatalf("pricing fetched %d times, want the second read cached", srv.calls)
	}
	srv.mu.Unlock()

	now = now.Add(6 * time.Minute)
	if _, err := client.Pricing(ctx); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.calls != 2 {
		t.Fatalf("expired pricing fetched %d times total, want 2", srv.calls)
	}
	srv.mu.Unlock()
	client.ForgetPricing()
	if _, err := client.Pricing(ctx); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.calls != 3 {
		t.Fatalf("forgotten pricing fetched %d times total, want 3", srv.calls)
	}
	srv.mu.Unlock()
}

func TestMeterAddReadsMissingPriceFromClientCatalog(t *testing.T) {
	srv := &pricingServer{items: []Price{
		{Meter: "tool_call", Unit: "call", Pricing: "unit", UnitPriceMicros: 1_000_000, UnitSize: 100, PriceVersion: "2026-12-18"},
	}}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	client, err := New(Config{
		Issuer: ts.URL, ClientID: "app", ClientSecret: "secret",
		PublicURL: "https://app.example.test", Secret: "0123456789abcdef0123456789abcdef", DB: &sql.DB{},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := &Meter{Client: client, Prices: PriceCatalog{}}
	exec := &captureExec{}
	day := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	if err := m.Add(context.Background(), exec, Increment{OrgID: "org-1", Meter: "tool_call", Day: day, Quantity: 3}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(context.Background(), exec, Increment{OrgID: "org-1", Meter: "tool_call", Day: day, Quantity: 2}); err != nil {
		t.Fatal(err)
	}
	if len(exec.args) != 2 || exec.args[0][6] != "unit" || exec.args[0][7] != "call" || exec.args[0][9].(int64) != 100 {
		t.Fatalf("meter upsert args = %#v", exec.args)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.calls != 1 {
		t.Fatalf("pricing fetched %d times for an already cached catalog, want 1", srv.calls)
	}
}

func TestEnqueueOutboxMergesMeterFieldsIntoMeta(t *testing.T) {
	exec := &captureExec{}
	err := EnqueueOutbox(context.Background(), exec, OutboxEntry{
		OrgID: "org", Kind: "usage", AmountMicros: -2_500_000, ExternalID: "usage:day",
		Quantity: 250, Unit: "reveal", UnitPriceMicros: 1_000_000, UnitSize: 100, Pricing: "unit",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(exec.args) != 1 || len(exec.args[0]) != 7 {
		t.Fatalf("outbox insert args = %#v, want 7", exec.args)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(exec.args[0][6].(string)), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["quantity"] != float64(250) || meta["unit"] != "reveal" || meta["unit_price_micros"] != float64(1_000_000) ||
		meta["unit_size"] != float64(100) || meta["pricing"] != "unit" {
		t.Fatalf("outbox meta = %+v", meta)
	}
	// The ledger post built by FlushOutbox lifts the same fields to the top level.
	post := LedgerPost{Meta: meta}
	meterFieldsFromMeta(&post)
	if post.Quantity != 250 || post.Unit != "reveal" || post.UnitPriceMicros != 1_000_000 || post.UnitSize != 100 || post.Pricing != "unit" {
		t.Fatalf("lifted post = %+v", post)
	}
}

type blockingExec struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingExec) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return staticResult{}, nil
}

func TestMemoryMeterBufferedAndInflightPending(t *testing.T) {
	m := &Meter{Prices: PriceCatalog{
		"requests": {Meter: "requests", Unit: "request", Pricing: "unit", UnitPriceMicros: 1_000_000, UnitSize: 5_000},
		"cost":     {Meter: "cost", Unit: "token", Pricing: "cost"},
	}}
	mm := NewMemoryMeter(m)
	day := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := mm.AddUnpriced(Increment{OrgID: "org-1", Meter: "requests", Day: day, Quantity: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := mm.AddUnpriced(Increment{OrgID: "org-1", UserID: "u-1", Meter: "cost", Day: day, Quantity: 10, AccruedMicros: 77}); err != nil {
		t.Fatal(err)
	}
	got, err := mm.Buffered("org-1", "")
	if err != nil || got.Org != 5*200+77 || got.User != 0 {
		t.Fatalf("Buffered = (%+v, %v), want Org=%d User=0", got, err, 5*200+77)
	}
	got, err = mm.Buffered("org-1", "u-1")
	if err != nil || got.User != 77 || got.Org != 5*200+77 {
		t.Fatalf("Buffered member = (%+v, %v), want Org=%d User=77", got, err, 5*200+77)
	}

	// While a flush is in progress the rows are still counted as pending, and
	// a replace of the price catalog is visible to the next Buffered call.
	exec := &blockingExec{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- mm.Flush(context.Background(), exec) }()
	<-exec.entered
	got, err = mm.Buffered("org-1", "")
	if err != nil || got.Org != 5*200+77 {
		t.Fatalf("Buffered during flush = (%+v, %v), want Org=%d", got, err, 5*200+77)
	}
	m.SetPrices(PriceCatalog{
		"requests": {Meter: "requests", Unit: "request", Pricing: "unit", UnitPriceMicros: 2_000_000, UnitSize: 5_000},
		"cost":     {Meter: "cost", Unit: "token", Pricing: "cost"},
	})
	if err := mm.AddUnpriced(Increment{OrgID: "org-1", Meter: "requests", Day: day, Quantity: 1}); err != nil {
		t.Fatal(err)
	}
	got, err = mm.Buffered("org-1", "")
	if err != nil || got.Org != 5*400+77+400 {
		t.Fatalf("Buffered after SetPrices/new row = (%+v, %v), want Org=%d", got, err, 5*400+77+400)
	}
	close(exec.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, err = mm.Buffered("org-1", "")
	if err != nil || got.Org != 400 {
		t.Fatalf("Buffered after flush = (%+v, %v), want Org=400 (new row still buffered)", got, err)
	}
}
