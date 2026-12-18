// Package kaiauth signs people into a Kai app through kai-auth.
//
// The app registers the routes (login, callback, logout), wraps its handler in
// Middleware, and reads the signed-in person with FromContext. Sessions live in
// the app's own database (the Schema table), in a host-only cookie, and are
// revocable. Who the person is, and their role in each org, comes from
// kai-auth's service API and is re-read at most every SnapshotTTL, so a removed
// member or a "sign out everywhere" reaches the app within that time.
package kaiauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Schema is the app-side session table. Run it as one of the app's migrations.
const Schema = `
CREATE TABLE IF NOT EXISTS kaiauth_sessions (
	token_hash text PRIMARY KEY,
	user_id text NOT NULL,
	active_org_id text NOT NULL DEFAULT '',
	created_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS kaiauth_sessions_user ON kaiauth_sessions(user_id);
`

const (
	// SnapshotTTL is how long an identity snapshot is trusted before kai-auth
	// is asked again.
	SnapshotTTL = time.Minute
	// snapshotStale is how long a snapshot may keep serving while kai-auth is
	// unreachable. After that the person is signed out until it answers.
	snapshotStale = 10 * time.Minute

	sessionLifetime = 30 * 24 * time.Hour
	stateLifetime   = 10 * time.Minute

	LoginPath    = "/auth/login"
	CallbackPath = "/auth/callback"
	LogoutPath   = "/auth/logout"
)

// Roles an org member can hold in kai-auth.
const (
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleMember = "member"
)

type Config struct {
	// Issuer is kai-auth's origin, e.g. https://account.kai.cafe.
	Issuer string
	// ClientID and ClientSecret are what `kai-auth clients add` printed.
	ClientID     string
	ClientSecret string
	// PublicURL is this app's origin, e.g. https://ssh.kai.cafe. The callback
	// is PublicURL + CallbackPath and must be registered with the client.
	PublicURL string
	// Secret signs the sign-in state cookie and derives CSRF tokens.
	Secret string
	// DB holds the kaiauth_sessions table (Schema).
	DB *sql.DB
	// CookieName is the session cookie; default "kai_session".
	CookieName string
	// OnSignIn runs after a successful sign-in, before the session starts:
	// the place to upsert the app's shadow user and org rows.
	OnSignIn func(ctx context.Context, identity *Identity) error
	// HTTPClient talks to kai-auth; default has a 10s timeout.
	HTTPClient *http.Client
	// CreditTTL is how long a credit snapshot is cached; default 5s. A ledger
	// flush invalidates the org's cached snapshot immediately.
	CreditTTL time.Duration
	// PricingTTL is how long the price catalog from GET /v1/pricing is cached;
	// default 5m. A rollup row snapshots its price on first write, so a fresh
	// catalog only affects future days.
	PricingTTL time.Duration
}

// UserIdentity is one external account linked to a person in kai-auth.
type UserIdentity struct {
	Provider  string `json:"provider"`
	Subject   string `json:"subject"`
	Login     string `json:"login"`
	AvatarURL string `json:"avatar_url"`
}

type User struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Email      string         `json:"email"`
	Identities []UserIdentity `json:"identities,omitempty"`
}

// GitHubLogin is the linked GitHub account's login, or "" when none is linked.
func (u User) GitHubLogin() string {
	for _, identity := range u.Identities {
		if identity.Provider == "github" {
			return identity.Login
		}
	}
	return ""
}

type Org struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Slug     string `json:"slug"`
	Role     string `json:"role"`
	Personal bool   `json:"personal,omitempty"`
}

// IsAdmin is the role apps gate settings and machine credentials on.
func (o Org) IsAdmin() bool { return o.Role == RoleOwner || o.Role == RoleAdmin }

// IsOwner is the role billing and org deletion need.
func (o Org) IsOwner() bool { return o.Role == RoleOwner }

// Identity is the signed-in person on one request.
type Identity struct {
	User User
	Orgs []Org
	// Org is the org this session is working in, nil when the person belongs
	// to none.
	Org *Org

	sessionHash string
}

// Snapshot is kai-auth's answer for one user (GET /v1/users/{id}).
type Snapshot struct {
	User              User       `json:"user"`
	Orgs              []Org      `json:"orgs"`
	SessionsRevokedAt *time.Time `json:"sessions_revoked_at"`
}

type Client struct {
	cfg Config

	// discovered is kai-auth's discovery document, read on first use so an
	// app starts, and serves signed-in pages, while kai-auth is unreachable.
	discoverMu sync.Mutex
	discovered *discovery

	mu        sync.Mutex
	snapshots map[string]cachedSnapshot
	now       func() time.Time

	creditMu  sync.Mutex
	credits   map[string]cachedCredit
	creditTTL time.Duration

	pricingMu  sync.Mutex
	pricing    PriceCatalog
	pricingAt  time.Time
	pricingTTL time.Duration
}

type cachedSnapshot struct {
	snap    *Snapshot
	fetched time.Time
}

// New validates the configuration. It makes no request: kai-auth's discovery
// document is read when the first sign-in starts.
func New(cfg Config) (*Client, error) {
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	switch {
	case cfg.Issuer == "", cfg.ClientID == "", cfg.ClientSecret == "", cfg.PublicURL == "":
		return nil, errors.New("kaiauth: Issuer, ClientID, ClientSecret and PublicURL are required")
	case len(cfg.Secret) < 32:
		return nil, errors.New("kaiauth: Secret must be at least 32 characters")
	case cfg.DB == nil:
		return nil, errors.New("kaiauth: DB is required")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "kai_session"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.CreditTTL <= 0 {
		cfg.CreditTTL = 5 * time.Second
	}
	if cfg.PricingTTL <= 0 {
		cfg.PricingTTL = 5 * time.Minute
	}
	return &Client{cfg: cfg, snapshots: map[string]cachedSnapshot{}, credits: map[string]cachedCredit{}, creditTTL: cfg.CreditTTL, pricingTTL: cfg.PricingTTL, now: time.Now}, nil
}

type discovery struct {
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	endSess  string
}

// discover reads kai-auth's discovery document once; a failure is retried on
// the next call.
func (c *Client) discover(ctx context.Context) (*discovery, error) {
	c.discoverMu.Lock()
	defer c.discoverMu.Unlock()
	if c.discovered != nil {
		return c.discovered, nil
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c.cfg.HTTPClient), c.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("kaiauth: discovery at %s: %w", c.cfg.Issuer, err)
	}
	var extra struct {
		EndSession string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&extra)
	c.discovered = &discovery{
		verifier: provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID}),
		oauth: oauth2.Config{
			ClientID:     c.cfg.ClientID,
			ClientSecret: c.cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  c.cfg.PublicURL + CallbackPath,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		endSess: extra.EndSession,
	}
	return c.discovered, nil
}

// Routes registers the login, callback and logout handlers.
func (c *Client) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+LoginPath, c.handleLogin)
	mux.HandleFunc("GET "+CallbackPath, c.handleCallback)
	mux.HandleFunc("GET "+LogoutPath, c.handleLogout)
}

// HandleLogin, HandleCallback and HandleLogout are the sign-in routes for an
// app that resolves its Client per request, so replacing the Client with one
// pointed at a different public URL keeps the registered routes live.
func (c *Client) HandleLogin(w http.ResponseWriter, r *http.Request)    { c.handleLogin(w, r) }
func (c *Client) HandleCallback(w http.ResponseWriter, r *http.Request) { c.handleCallback(w, r) }
func (c *Client) HandleLogout(w http.ResponseWriter, r *http.Request)   { c.handleLogout(w, r) }

type identityKey struct{}

// FromContext is the signed-in identity, or nil.
func FromContext(ctx context.Context) *Identity {
	id, _ := ctx.Value(identityKey{}).(*Identity)
	return id
}

// WithIdentity puts an identity on a context: Middleware's job, and the way a
// test signs a request in without kai-auth.
func WithIdentity(ctx context.Context, identity *Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, identity)
}

// Middleware resolves the session cookie to an Identity. It never refuses: a
// signed-out request carries no identity and each route decides.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if identity := c.identity(r); identity != nil {
			r = r.WithContext(WithIdentity(r.Context(), identity))
		}
		next.ServeHTTP(w, r)
	})
}

func (c *Client) identity(r *http.Request) *Identity {
	cookie, err := r.Cookie(c.cfg.CookieName)
	if err != nil || cookie.Value == "" || len(cookie.Value) > 100 {
		return nil
	}
	hash := hashToken(cookie.Value)
	var userID, activeOrg string
	var created time.Time
	err = c.cfg.DB.QueryRowContext(r.Context(), `SELECT user_id, active_org_id, created_at FROM kaiauth_sessions
		WHERE token_hash=$1 AND expires_at>now()`, hash).Scan(&userID, &activeOrg, &created)
	if err != nil {
		return nil
	}
	snap, err := c.snapshot(r.Context(), userID)
	if err != nil {
		return nil
	}
	if snap == nil || (snap.SessionsRevokedAt != nil && !created.After(*snap.SessionsRevokedAt)) {
		_, _ = c.cfg.DB.ExecContext(r.Context(), `DELETE FROM kaiauth_sessions WHERE token_hash=$1`, hash)
		return nil
	}
	return newIdentity(snap, activeOrg, hash)
}

func newIdentity(snap *Snapshot, activeOrg, sessionHash string) *Identity {
	identity := &Identity{User: snap.User, Orgs: snap.Orgs, sessionHash: sessionHash}
	for i := range identity.Orgs {
		if identity.Orgs[i].ID == activeOrg {
			identity.Org = &identity.Orgs[i]
		}
	}
	if identity.Org == nil && len(identity.Orgs) > 0 {
		identity.Org = &identity.Orgs[0]
	}
	return identity
}

// snapshot is the user's identity from kai-auth, cached for SnapshotTTL. nil
// with no error means the account is gone.
func (c *Client) snapshot(ctx context.Context, userID string) (*Snapshot, error) {
	now := c.now()
	c.mu.Lock()
	cached, ok := c.snapshots[userID]
	c.mu.Unlock()
	if ok && now.Sub(cached.fetched) < SnapshotTTL {
		return cached.snap, nil
	}
	snap, err := c.User(ctx, userID)
	if err != nil {
		if ok && now.Sub(cached.fetched) < snapshotStale {
			return cached.snap, nil
		}
		return nil, err
	}
	c.mu.Lock()
	c.snapshots[userID] = cachedSnapshot{snap: snap, fetched: now}
	c.mu.Unlock()
	return snap, nil
}

// Forget drops a cached snapshot, so the next request re-reads kai-auth.
func (c *Client) Forget(userID string) {
	c.mu.Lock()
	delete(c.snapshots, userID)
	c.mu.Unlock()
}

// SwitchOrg makes orgID the session's active org. An org the person is not in
// is refused with ErrNotMember.
func (c *Client) SwitchOrg(ctx context.Context, identity *Identity, orgID string) error {
	for i := range identity.Orgs {
		if identity.Orgs[i].ID == orgID {
			_, err := c.cfg.DB.ExecContext(ctx, `UPDATE kaiauth_sessions SET active_org_id=$1 WHERE token_hash=$2`,
				orgID, identity.sessionHash)
			if err == nil {
				identity.Org = &identity.Orgs[i]
			}
			return err
		}
	}
	return ErrNotMember
}

var ErrNotMember = errors.New("kaiauth: not a member of that org")

// CSRFToken is HMAC(Secret, session): the value the SPA sends as X-Kai-CSRF.
func (c *Client) CSRFToken(identity *Identity) string {
	mac := hmac.New(sha256.New, []byte(c.cfg.Secret))
	mac.Write([]byte("csrf:" + identity.sessionHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// CSRFValid checks the X-Kai-CSRF header of a signed-in request.
func (c *Client) CSRFValid(r *http.Request) bool {
	identity := FromContext(r.Context())
	sent := strings.TrimSpace(r.Header.Get("X-Kai-CSRF"))
	return identity != nil && sent != "" && subtle.ConstantTimeCompare([]byte(sent), []byte(c.CSRFToken(identity))) == 1
}

// LoginURL is where a signed-out page sends the browser, returning to path.
func LoginURL(returnPath string) string {
	return LoginPath + "?return=" + url.QueryEscape(safeReturn(returnPath))
}

// SignOut ends this browser's session in the app and answers where to send
// the browser to end it at kai-auth too.
func (c *Client) SignOut(w http.ResponseWriter, r *http.Request) string {
	if cookie, err := r.Cookie(c.cfg.CookieName); err == nil && cookie.Value != "" {
		_, _ = c.cfg.DB.ExecContext(r.Context(), `DELETE FROM kaiauth_sessions WHERE token_hash=$1`, hashToken(cookie.Value))
	}
	c.setCookie(w, c.cfg.CookieName, "", -1)
	d, err := c.discover(r.Context())
	if err != nil || d.endSess == "" {
		return "/"
	}
	return d.endSess + "?" + url.Values{
		"client_id":                {c.cfg.ClientID},
		"post_logout_redirect_uri": {c.cfg.PublicURL + "/"},
	}.Encode()
}

// ManageURL is kai-auth's page for an org: members, invitations, domain.
// BillingURL is the shared-wallet dashboard in kai-auth for orgID.
func (c *Client) BillingURL(orgID string) string {
	if orgID == "" {
		return c.cfg.Issuer + "/"
	}
	return c.cfg.Issuer + "/orgs/" + url.PathEscape(orgID) + "/billing"
}

func (c *Client) ManageURL(orgID string) string {
	if orgID == "" {
		return c.cfg.Issuer + "/"
	}
	return c.cfg.Issuer + "/#org-" + url.PathEscape(orgID)
}

type signinState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Return   string `json:"r"`
	Expires  int64  `json:"e"`
}

const stateCookie = "kaiauth_state"

func (c *Client) handleLogin(w http.ResponseWriter, r *http.Request) {
	d, err := c.discover(r.Context())
	if err != nil {
		http.Error(w, "kai-auth did not answer. Try again in a moment.", http.StatusBadGateway)
		return
	}
	st := signinState{
		State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier(),
		Return: safeReturn(r.URL.Query().Get("return")), Expires: c.now().Add(stateLifetime).Unix(),
	}
	c.setCookie(w, stateCookie, c.sign(st), int(stateLifetime.Seconds()))
	http.Redirect(w, r, d.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (c *Client) handleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := oidc.ClientContext(r.Context(), c.cfg.HTTPClient)
	st, ok := c.unsign(r)
	c.setCookie(w, stateCookie, "", -1)
	q := r.URL.Query()
	if !ok || q.Get("state") != st.State {
		http.Redirect(w, r, LoginURL("/"), http.StatusFound)
		return
	}
	if e := q.Get("error"); e != "" {
		http.Error(w, "Sign-in did not complete: "+e, http.StatusUnauthorized)
		return
	}
	d, err := c.discover(ctx)
	if err != nil {
		http.Error(w, "kai-auth did not answer. Try again in a moment.", http.StatusBadGateway)
		return
	}
	token, err := d.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		http.Error(w, "Sign-in did not complete. Try again.", http.StatusBadGateway)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := d.verifier.Verify(ctx, raw)
	if err != nil || idToken.Nonce != st.Nonce {
		http.Error(w, "Sign-in did not complete. Try again.", http.StatusUnauthorized)
		return
	}
	c.Forget(idToken.Subject)
	snap, err := c.snapshot(r.Context(), idToken.Subject)
	if err != nil || snap == nil {
		http.Error(w, "kai-auth did not answer. Try again in a moment.", http.StatusBadGateway)
		return
	}
	sessionToken := randomToken()
	identity := newIdentity(snap, "", hashToken(sessionToken))
	if c.cfg.OnSignIn != nil {
		if err := c.cfg.OnSignIn(r.Context(), identity); err != nil {
			http.Error(w, "Sign-in could not be completed.", http.StatusInternalServerError)
			return
		}
	}
	activeOrg := ""
	if identity.Org != nil {
		activeOrg = identity.Org.ID
	}
	if _, err := c.cfg.DB.ExecContext(r.Context(), `INSERT INTO kaiauth_sessions(token_hash,user_id,active_org_id,expires_at)
		VALUES($1,$2,$3,$4)`, identity.sessionHash, snap.User.ID, activeOrg, c.now().Add(sessionLifetime)); err != nil {
		http.Error(w, "Sign-in could not be completed.", http.StatusInternalServerError)
		return
	}
	c.setCookie(w, c.cfg.CookieName, sessionToken, int(sessionLifetime.Seconds()))
	http.Redirect(w, r, st.Return, http.StatusFound)
}

func (c *Client) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, c.SignOut(w, r), http.StatusFound)
}

func (c *Client) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(c.cfg.PublicURL, "https://"),
	})
}

func (c *Client) sign(st signinState) string {
	raw, _ := json.Marshal(st)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(c.cfg.Secret))
	mac.Write([]byte("state:" + payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c *Client) unsign(r *http.Request) (signinState, bool) {
	var st signinState
	cookie, err := r.Cookie(stateCookie)
	if err != nil {
		return st, false
	}
	payload, sig, found := strings.Cut(cookie.Value, ".")
	mac := hmac.New(sha256.New, []byte(c.cfg.Secret))
	mac.Write([]byte("state:" + payload))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !found || !hmac.Equal([]byte(sig), []byte(want)) {
		return st, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Expires < c.now().Unix() {
		return st, false
	}
	return st, true
}

// safeReturn keeps a post-sign-in destination on this app's origin.
func safeReturn(value string) string {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return "/"
	}
	u, err := url.Parse(value)
	if err != nil || u.IsAbs() || u.Host != "" {
		return "/"
	}
	return value
}

func randomToken() string {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
