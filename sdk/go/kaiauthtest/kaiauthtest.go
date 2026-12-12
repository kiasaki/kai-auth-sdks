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
	"strings"
	"sync"
	"time"

	kaiauth "github.com/kiasaki/kai-auth-sdks/sdk/go"
)

// Fake is kai-auth's service API for a fixed set of people. Point the app's
// kaiauth Issuer at it. It checks no client credentials and has no OIDC
// endpoints: signing in through it is not possible, only being signed in.
type Fake struct {
	mu    sync.Mutex
	users map[string]kaiauth.Snapshot
}

// NewFake holds no one yet; Put adds people.
func NewFake() *Fake { return &Fake{users: map[string]kaiauth.Snapshot{}} }

// Put adds or replaces one person's snapshot: who they are and their orgs.
func (f *Fake) Put(snap kaiauth.Snapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[snap.User.ID] = snap
}

// ServeHTTP answers GET /v1/users/{id}, and 404 for anyone it does not hold.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/v1/users/")
	if r.Method != http.MethodGet || !ok {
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
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snap)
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
