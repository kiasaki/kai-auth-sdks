// Package kaiauthtest stands in for kai-auth when an app is tested end to end
// without it: a browser walk, a local demo. Fake answers kai-auth's service API
// for the people it holds, and StartSession writes the session a sign-in would
// have, so a browser carrying its cookie is signed in through the app's real
// kaiauth middleware.
//
// Go handler tests need neither: they put an identity on the request with
// kaiauth.WithIdentity.
package kaiauthtest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	kaiauth "github.com/kiasaki/kai-auth-sdks/sdk/go"
)

// Fake is kai-auth's service API for a fixed set of people and orgs. Point the
// app's kaiauth Issuer at it. It checks no client credentials and has no OIDC
// endpoints: signing in through it is not possible, only being signed in.
type Fake struct {
	mu         sync.Mutex
	users      map[string]kaiauth.Snapshot
	orgs       map[string]kaiauth.OrgInfo
	identities map[string]string
	credits    map[string]fakeCredit
	ledger     map[string]map[string]kaiauth.LedgerEntry // org -> app+external
	ledgerSeq  int64
	entries    []kaiauth.LedgerEntry
	slices     map[string]*fakeSlice
}

type fakeSlice struct {
	entry     kaiauth.LedgerEntry
	index     int
	revision  int
	finalized bool
	observed  time.Time
}

type fakeCredit struct {
	balance  int64
	byApp    map[string]int64
	budget   *int64
	currency string
}

// NewFake holds no one yet; Put adds people and PutOrg adds org details.
func NewFake() *Fake {
	return &Fake{
		users:      map[string]kaiauth.Snapshot{},
		orgs:       map[string]kaiauth.OrgInfo{},
		identities: map[string]string{},
		credits:    map[string]fakeCredit{},
		ledger:     map[string]map[string]kaiauth.LedgerEntry{},
		slices:     map[string]*fakeSlice{},
	}
}

func (f *Fake) creditState(orgID string) fakeCredit {
	st, ok := f.credits[orgID]
	if !ok {
		st = fakeCredit{currency: "usd", byApp: map[string]int64{}}
		f.credits[orgID] = st
	}
	if st.byApp == nil {
		st.byApp = map[string]int64{}
	}
	if st.currency == "" {
		st.currency = "usd"
	}
	return st
}

// PutCredit sets an org's wallet balance and optional budget in the fake.
func (f *Fake) PutCredit(orgID string, balanceMicros int64, budgetRemaining *int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.creditState(orgID)
	st.balance = balanceMicros
	st.budget = budgetRemaining
	f.credits[orgID] = st
}

// PutAppBalance sets the per-app balance included in credit responses.
func (f *Fake) PutAppBalance(orgID, app string, micros int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.creditState(orgID)
	st.byApp[app] = micros
	f.credits[orgID] = st
}

// Ledger returns the entries posted to the fake, oldest first.
func (f *Fake) Ledger() []kaiauth.LedgerEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]kaiauth.LedgerEntry(nil), f.entries...)
}

func identityKey(provider, subject string) string { return provider + "\x00" + subject }

// Put adds or replaces one person's snapshot: who they are and their orgs.
func (f *Fake) Put(snap kaiauth.Snapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[snap.User.ID] = snap
	for _, org := range snap.Orgs {
		info, ok := f.orgs[org.ID]
		if !ok {
			info = kaiauth.OrgInfo{ID: org.ID, Identities: []kaiauth.OrgIdentity{}}
		}
		info.Name, info.Slug, info.Personal = org.Name, org.Slug, org.Personal
		f.orgs[org.ID] = info
	}
}

// PutOrg adds or replaces one org's details, including its identity bindings.
func (f *Fake) PutOrg(org kaiauth.OrgInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if org.Identities == nil {
		org.Identities = []kaiauth.OrgIdentity{}
	}
	f.orgs[org.ID] = org
	for _, identity := range org.Identities {
		f.identities[identityKey(identity.Provider, identity.Subject)] = org.ID
	}
}

// ServeHTTP answers the service API routes for the people and orgs it holds.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/ledger":
		f.servePostLedger(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/ledger/slices":
		f.servePostLedgerSlice(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/"):
		f.serveUser(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/orgs/by-identity/"):
		f.serveOrgByIdentity(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/orgs/") && strings.HasSuffix(r.URL.Path, "/credit"):
		f.serveCredit(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/orgs/"):
		f.serveOrg(w, r)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/orgs/"):
		f.serveBindOrgIdentity(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *Fake) serveCredit(w http.ResponseWriter, r *http.Request) {
	rest, _ := strings.CutPrefix(r.URL.Path, "/v1/orgs/")
	orgID := strings.TrimSuffix(rest, "/credit")
	f.mu.Lock()
	st := f.creditState(orgID)
	org, found := f.orgs[orgID]
	if !found {
		// The wallet exists for an org even when identity details were never put.
		org = kaiauth.OrgInfo{ID: orgID}
	}
	byApp := map[string]int64{}
	for k, v := range st.byApp {
		byApp[k] = v
	}
	balance := st.balance
	budget := st.budget
	currency := st.currency
	f.mu.Unlock()
	allowed := balance > 0 && (budget == nil || *budget > 0)
	writeFakeJSON(w, http.StatusOK, kaiauth.Credit{
		OrgID: org.ID, BalanceMicros: balance, AvailableMicros: balance,
		BudgetRemainingMicros: budget, Currency: currency, Allowed: allowed, ByAppMicros: byApp,
	})
}

func (f *Fake) servePostLedger(w http.ResponseWriter, r *http.Request) {
	var entry kaiauth.LedgerPost
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil || entry.OrgID == "" || entry.ExternalID == "" {
		writeFakeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "validation_failed"}})
		return
	}
	app, _, _ := r.BasicAuth()
	if app == "" {
		app = "app"
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	byOrg := f.ledger[entry.OrgID]
	if byOrg == nil {
		byOrg = map[string]kaiauth.LedgerEntry{}
		f.ledger[entry.OrgID] = byOrg
	}
	key := app + "\x00" + entry.ExternalID
	st := f.creditState(entry.OrgID)
	if existing, ok := byOrg[key]; ok {
		writeFakeJSON(w, http.StatusOK, kaiauth.LedgerResult{Entry: existing, Applied: false, BalanceMicros: st.balance})
		return
	}
	f.ledgerSeq++
	st.balance += entry.AmountMicros
	st.byApp[app] += entry.AmountMicros
	f.credits[entry.OrgID] = st
	var userID *string
	if entry.UserID != "" {
		u := entry.UserID
		userID = &u
	}
	row := kaiauth.LedgerEntry{
		ID: Int64String(f.ledgerSeq), OrgID: entry.OrgID, App: app, UserID: userID, Kind: entry.Kind,
		AmountMicros: entry.AmountMicros, BalanceAfterMicros: st.balance, ExternalID: entry.ExternalID,
		Description: entry.Description, Meta: entry.Meta, CreatedAt: time.Now().UTC(),
		Quantity: entry.Quantity, Unit: entry.Unit, UnitPriceMicros: entry.UnitPriceMicros,
		UnitSize: entry.UnitSize, Pricing: entry.Pricing,
	}
	byOrg[key] = row
	f.entries = append(f.entries, row)
	writeFakeJSON(w, http.StatusOK, kaiauth.LedgerResult{Entry: row, Applied: true, BalanceMicros: st.balance})
}

func (f *Fake) servePostLedgerSlice(w http.ResponseWriter, r *http.Request) {
	var p kaiauth.SlicePost
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.OrgID == "" || p.Day == "" || p.Meter == "" ||
		p.AmountMicros > 0 || p.Quantity < 0 || (p.AmountMicros == 0 && p.Quantity == 0) {
		writeFakeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "validation_failed"}})
		return
	}
	app, _, _ := r.BasicAuth()
	if app == "" {
		app = "app"
	}
	scope := "org"
	if p.UserID != "" {
		scope = "user:" + p.UserID
	}
	unitSize := p.UnitSize
	if unitSize <= 0 {
		unitSize = 1
	}
	pricing := p.Pricing
	if pricing == "" {
		pricing = "unit"
	}
	key := app + "\x00" + p.OrgID + "\x00" + p.Day + "\x00" + scope + "\x00" + p.Meter
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.creditState(p.OrgID)
	existing := f.slices[key]
	same := existing != nil && existing.entry.Quantity == p.Quantity && existing.entry.AmountMicros == p.AmountMicros &&
		existing.entry.Unit == p.Unit && existing.entry.Pricing == pricing &&
		existing.entry.UnitPriceMicros == p.UnitPriceMicros && existing.entry.UnitSize == unitSize
	if existing != nil && !same && !existing.observed.IsZero() && !p.ObservedAt.IsZero() && p.ObservedAt.Before(existing.observed) {
		writeFakeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "stale_snapshot"}})
		return
	}
	if same {
		applied := false
		if p.Final && !existing.finalized {
			existing.finalized = true
			existing.revision++
			existing.entry.Revision = existing.revision
			fin := true
			existing.entry.Finalized = &fin
			f.entries[existing.index] = existing.entry
			applied = true
		}
		writeFakeJSON(w, http.StatusOK, kaiauth.SliceResult{Entry: existing.entry, Applied: applied, BalanceMicros: st.balance, Revision: existing.revision, Finalized: existing.finalized})
		return
	}
	if existing != nil && existing.finalized && !p.Revise {
		writeFakeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "slice_finalized"}})
		return
	}
	delta := p.AmountMicros
	if existing != nil {
		delta = p.AmountMicros - existing.entry.AmountMicros
	}
	st.balance += delta
	st.byApp[app] += delta
	f.credits[p.OrgID] = st
	var userID *string
	if p.UserID != "" {
		u := p.UserID
		userID = &u
	}
	fin := p.Final || (existing != nil && existing.finalized)
	finValue := fin
	finPtr := &finValue
	entry := kaiauth.LedgerEntry{
		ID: "slice:1", OrgID: p.OrgID, App: app, UserID: userID, Kind: "usage",
		AmountMicros: p.AmountMicros, BalanceAfterMicros: st.balance,
		ExternalID:  "slice:" + p.Day + ":" + scope + ":" + p.Meter,
		Description: p.Day + " " + p.Meter, Meta: p.Meta,
		CreatedAt: time.Date(2000, 1, 1, 12, 0, 0, 0, time.UTC),
		Quantity:  p.Quantity, Unit: p.Unit, UnitPriceMicros: p.UnitPriceMicros,
		UnitSize: unitSize, Pricing: pricing, Slice: true, SliceDay: p.Day, Meter: p.Meter,
		Finalized: finPtr,
	}
	if existing == nil {
		f.ledgerSeq++
		entry.ID = "slice:" + Int64String(f.ledgerSeq)
		entry.Revision = 1
		existing = &fakeSlice{entry: entry, index: len(f.entries), revision: 1, finalized: fin}
		f.slices[key] = existing
		f.entries = append(f.entries, entry)
	} else {
		existing.entry = entry
		existing.revision++
		existing.finalized = fin
		entry.Revision = existing.revision
		entry.ID = f.entries[existing.index].ID
		existing.entry.ID = entry.ID
		existing.entry.Revision = entry.Revision
		f.entries[existing.index] = existing.entry
	}
	if !p.ObservedAt.IsZero() {
		existing.observed = p.ObservedAt.UTC()
	}
	writeFakeJSON(w, http.StatusCreated, kaiauth.SliceResult{Entry: existing.entry, Applied: true, BalanceMicros: st.balance, Revision: existing.revision, Finalized: existing.finalized})
}

func Int64String(n int64) string {
	return strconv.FormatInt(n, 10)
}

func (f *Fake) serveUser(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/users/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	snap, found := f.users[id]
	f.mu.Unlock()
	if !found {
		http.NotFound(w, r)
		return
	}
	writeFakeJSON(w, http.StatusOK, snap)
}

func (f *Fake) serveOrgByIdentity(w http.ResponseWriter, r *http.Request) {
	rest, _ := strings.CutPrefix(r.URL.Path, "/v1/orgs/by-identity/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	orgID, found := f.identities[identityKey(parts[0], parts[1])]
	org := f.orgs[orgID]
	f.mu.Unlock()
	if !found {
		http.NotFound(w, r)
		return
	}
	writeFakeJSON(w, http.StatusOK, org)
}

func (f *Fake) serveOrg(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/orgs/")
	if !ok || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	org, found := f.orgs[id]
	f.mu.Unlock()
	if !found {
		http.NotFound(w, r)
		return
	}
	writeFakeJSON(w, http.StatusOK, org)
}

func (f *Fake) serveBindOrgIdentity(w http.ResponseWriter, r *http.Request) {
	rest, _ := strings.CutPrefix(r.URL.Path, "/v1/orgs/")
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[1] != "identities" {
		http.NotFound(w, r)
		return
	}
	orgID, provider := parts[0], parts[2]
	var body struct {
		Subject string `json:"subject"`
		Login   string `json:"login"`
		ActorID string `json:"actor_user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Subject == "" {
		writeFakeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]string{"code": "validation_failed"}})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	org, found := f.orgs[orgID]
	if !found {
		http.NotFound(w, r)
		return
	}
	allowed := false
	for _, snap := range f.users {
		if snap.User.ID != body.ActorID {
			continue
		}
		for _, memberOrg := range snap.Orgs {
			if memberOrg.ID == orgID && (memberOrg.Role == kaiauth.RoleOwner || memberOrg.Role == kaiauth.RoleAdmin) {
				allowed = true
			}
		}
	}
	if !allowed {
		writeFakeJSON(w, http.StatusForbidden, map[string]any{"error": map[string]string{"code": "forbidden"}})
		return
	}
	if bound, taken := f.identities[identityKey(provider, body.Subject)]; taken && bound != orgID {
		writeFakeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "identity_conflict"}})
		return
	}
	for i, identity := range org.Identities {
		if identity.Provider != provider {
			continue
		}
		if identity.Subject != body.Subject {
			writeFakeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "identity_conflict"}})
			return
		}
		org.Identities[i].Login = body.Login
		f.orgs[orgID] = org
		writeFakeJSON(w, http.StatusOK, org)
		return
	}
	org.Identities = append(org.Identities, kaiauth.OrgIdentity{Provider: provider, Subject: body.Subject, Login: body.Login})
	f.orgs[orgID] = org
	f.identities[identityKey(provider, body.Subject)] = orgID
	writeFakeJSON(w, http.StatusOK, org)
}

func writeFakeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// StartSession writes a kaiauth session for userID, working in orgID, into the
// app's database (the kaiauth.Schema table) and returns the cookie value. The
// cookie is named as the app's kaiauth Config names it, "kai_session" by
// default.
func StartSession(ctx context.Context, db *sql.DB, userID, orgID string, lifetime time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	_, err := db.ExecContext(ctx, `INSERT INTO kaiauth_sessions(token_hash,user_id,active_org_id,expires_at)
		VALUES($1,$2,$3,$4)`, hex.EncodeToString(sum[:]), userID, orgID, time.Now().Add(lifetime))
	if err != nil {
		return "", err
	}
	return token, nil
}
