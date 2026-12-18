package kaiauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type walletServer struct {
	mu       sync.Mutex
	balance  int64
	budget   *int64
	credits  int
	ledger   []LedgerPost
	lastAuth [2]string
	missing  map[string]bool
}

func (s *walletServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost && r.URL.Path == "/v1/ledger" {
		var post LedgerPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		s.mu.Lock()
		s.ledger = append(s.ledger, post)
		s.balance += post.AmountMicros
		balance := s.balance
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(LedgerResult{
			Entry:   LedgerEntry{ID: "1", OrgID: post.OrgID, App: "app", Kind: post.Kind, AmountMicros: post.AmountMicros, BalanceAfterMicros: balance, ExternalID: post.ExternalID},
			Applied: true, BalanceMicros: balance,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/credit") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/orgs/")
		orgID := strings.TrimSuffix(rest, "/credit")
		s.mu.Lock()
		if s.missing[orgID] {
			s.mu.Unlock()
			http.Error(w, `{"error":{"code":"not_found"}}`, http.StatusNotFound)
			return
		}
		s.credits++
		balance, budget := s.balance, s.budget
		userID := r.URL.Query().Get("user_id")
		s.mu.Unlock()
		// The fake proves the basic credentials and member query reached kai-auth.
		id, secret, ok := r.BasicAuth()
		if !ok || id != "app" || secret != "secret" || r.URL.Query().Get("x") != "" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		out := Credit{OrgID: orgID, BalanceMicros: balance, AvailableMicros: balance, BudgetRemainingMicros: budget, Currency: "usd", Allowed: balance > 0}
		if userID != "" {
			out.BudgetRemainingMicros = budget
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	http.NotFound(w, r)
}

func TestCreditCachesPerOrgAndMemberAndGateCountsHolds(t *testing.T) {
	srv := &walletServer{balance: 1_000_000, missing: map[string]bool{"missing-org": true}}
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

	credit, err := client.Credit(ctx, "org-1")
	if err != nil || credit.BalanceMicros != 1_000_000 || !credit.Allowed {
		t.Fatalf("credit = %+v err=%v", credit, err)
	}
	if _, err := client.Credit(ctx, "org-1"); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.credits != 1 {
		t.Fatalf("credit fetched %d times, want the second read cached", srv.credits)
	}
	srv.mu.Unlock()

	// A member-budgeted snapshot is a distinct cache entry and is also fetched.
	if _, err := client.CreditForUser(ctx, "org-1", "member-1"); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.credits != 2 {
		t.Fatalf("member credit fetched %d times total, want 2", srv.credits)
	}
	srv.mu.Unlock()

	// Holds turn a positive balance into a refusal without another HTTP call.
	gated, err := client.CreditGate(ctx, "org-1", 400_000)
	if err != nil || gated.HeldMicros != 400_000 || gated.AvailableMicros != 600_000 || !gated.Allowed {
		t.Fatalf("gated = %+v err=%v", gated, err)
	}
	gated, err = client.CreditGate(ctx, "org-1", 1_000_000)
	if err != nil || gated.AvailableMicros != 0 || gated.Allowed {
		t.Fatalf("fully held = %+v err=%v", gated, err)
	}
	// A negative hold is clamped to zero.
	if gated, _ := client.CreditGate(ctx, "org-1", -50); gated.HeldMicros != 0 || gated.AvailableMicros != 1_000_000 {
		t.Fatalf("negative hold = %+v", gated)
	}

	// A budget of zero refuses even with wallet balance, and a budget with money does not
	// reduce AvailableMicros by itself.
	zero := int64(0)
	srv.mu.Lock()
	srv.budget = &zero
	srv.mu.Unlock()
	client.ForgetCredit("org-1")
	if gated, err := client.CreditGate(ctx, "org-1", 0); err != nil || gated.Allowed {
		t.Fatalf("zero budget = %+v err=%v", gated, err)
	}

	// The TTL expiry refetches.
	srv.mu.Lock()
	srv.budget = nil
	srv.credits = 0
	srv.mu.Unlock()
	client.ForgetCredit("org-1")
	if _, err := client.Credit(ctx, "org-1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Second)
	if _, err := client.Credit(ctx, "org-1"); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.credits != 2 {
		t.Fatalf("expired credit fetched %d times, want 2", srv.credits)
	}
	srv.mu.Unlock()

	if _, err := client.Credit(ctx, "missing-org"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing org err = %v", err)
	}
	if _, err := client.Credit(ctx, ""); err == nil {
		t.Fatal("empty org id must be refused locally")
	}
	if got := client.BillingURL("org 1"); got != ts.URL+"/orgs/org%201/billing" {
		t.Fatalf("BillingURL = %q", got)
	}
	if got := client.ManageURL("org 1"); got != ts.URL+"/#org-org%201" {
		t.Fatalf("ManageURL = %q", got)
	}
	if got := client.ManageURL(""); got != ts.URL+"/" {
		t.Fatalf("ManageURL(\"\") = %q", got)
	}
}

func TestPostLedgerInvalidatesCreditCache(t *testing.T) {
	srv := &walletServer{balance: 1_000_000}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	client, err := New(Config{
		Issuer: ts.URL, ClientID: "app", ClientSecret: "secret",
		PublicURL: "https://app.example.test", Secret: "0123456789abcdef0123456789abcdef", DB: &sql.DB{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Credit(ctx, "org-1"); err != nil {
		t.Fatal(err)
	}
	result, err := client.PostLedger(ctx, LedgerPost{
		OrgID: "org-1", UserID: "member-1", Kind: "usage", AmountMicros: -250_000,
		ExternalID: "review:7", Description: "A review", Meta: map[string]any{"review_id": 7},
	})
	if err != nil || !result.Applied || result.BalanceMicros != 750_000 {
		t.Fatalf("post ledger = %+v err=%v", result, err)
	}
	// The next credit read sees the new balance without waiting for TTL.
	credit, err := client.Credit(ctx, "org-1")
	if err != nil || credit.BalanceMicros != 750_000 {
		t.Fatalf("credit after ledger post = %+v err=%v", credit, err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.ledger) != 1 || srv.ledger[0].UserID != "member-1" || srv.ledger[0].Meta["review_id"].(float64) != 7 {
		t.Fatalf("posted ledger = %+v", srv.ledger)
	}
}

func TestPostLedgerRefusesNonSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "insufficient credit", http.StatusUnprocessableEntity)
	}))
	defer ts.Close()
	client, err := New(Config{
		Issuer: ts.URL, ClientID: "app", ClientSecret: "secret",
		PublicURL: "https://app.example.test", Secret: "0123456789abcdef0123456789abcdef", DB: &sql.DB{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PostLedger(context.Background(), LedgerPost{OrgID: "org-1", Kind: "usage", AmountMicros: -1, ExternalID: "x"}); err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("ledger 422 err = %v", err)
	}
}
