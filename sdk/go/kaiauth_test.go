package kaiauth

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// unreachable fails every request, standing in for a kai-auth that is down.
type unreachable struct{}

func (unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("kai-auth is down")
}

func offlineClient(t *testing.T) *Client {
	t.Helper()
	client, err := New(Config{
		Issuer: "https://account.example.test", ClientID: "app", ClientSecret: "secret",
		PublicURL: "https://app.example.test", Secret: "0123456789abcdef0123456789abcdef",
		DB: &sql.DB{}, HTTPClient: &http.Client{Transport: unreachable{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestNewMakesNoRequest(t *testing.T) {
	offlineClient(t) // The transport fails every request, so New must not make one.
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	if _, err := New(Config{Issuer: "https://account.example.test"}); err == nil {
		t.Fatal("New accepted a config with no client")
	}
	if _, err := New(Config{Issuer: "https://a.test", ClientID: "app", ClientSecret: "s", PublicURL: "https://b.test",
		Secret: "short", DB: &sql.DB{}}); err == nil {
		t.Fatal("New accepted a short secret")
	}
}

func TestLoginAnswersBadGatewayWhileKaiAuthIsDown(t *testing.T) {
	client := offlineClient(t)
	mux := http.NewServeMux()
	client.Routes(mux)
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, LoginURL("/hosts"), nil))
	if res.Code != http.StatusBadGateway {
		t.Fatalf("login with kai-auth down answered %d, want 502", res.Code)
	}
}

func TestLoginURLKeepsTheReturnOnThisOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"/hosts?tab=1":       "/auth/login?return=%2Fhosts%3Ftab%3D1",
		"https://evil.test/": "/auth/login?return=%2F",
		"//evil.test/":       "/auth/login?return=%2F",
		"/\\evil.test":       "/auth/login?return=%2F",
		"hosts":              "/auth/login?return=%2F",
	} {
		if got := LoginURL(in); got != want {
			t.Errorf("LoginURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCSRFTokenBindsTheSession(t *testing.T) {
	client := offlineClient(t)
	a := &Identity{sessionHash: "a"}
	b := &Identity{sessionHash: "b"}
	if client.CSRFToken(a) == client.CSRFToken(b) {
		t.Fatal("two sessions share a CSRF token")
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Kai-CSRF", client.CSRFToken(a))
	if !client.CSRFValid(req.WithContext(WithIdentity(req.Context(), a))) {
		t.Fatal("the session's own token was refused")
	}
	if client.CSRFValid(req.WithContext(WithIdentity(req.Context(), b))) {
		t.Fatal("another session's token was accepted")
	}
	if client.CSRFValid(req) {
		t.Fatal("a token was accepted with no session")
	}
}

func TestOrgRoles(t *testing.T) {
	for role, want := range map[string][2]bool{RoleOwner: {true, true}, RoleAdmin: {true, false}, RoleMember: {false, false}} {
		org := Org{Role: role}
		if org.IsAdmin() != want[0] || org.IsOwner() != want[1] {
			t.Errorf("%s: IsAdmin %v IsOwner %v", role, org.IsAdmin(), org.IsOwner())
		}
	}
}

func TestGitHubLoginAndPersonalOrgFieldsDecode(t *testing.T) {
	client := offlineClient(t)
	client.cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"user":{"id":"7","name":"Ada","email":"ada@example.test","identities":[{"provider":"github","subject":"1158933","login":"kiasaki","avatar_url":"https://example.test/a.png"}]},"orgs":[{"id":"9","name":"Personal","slug":"kiasaki","role":"owner","personal":true}],"sessions_revoked_at":null}`
		return response(http.StatusOK, body), nil
	})}
	snap, err := client.User(context.Background(), "7")
	if err != nil {
		t.Fatal(err)
	}
	if snap.User.GitHubLogin() != "kiasaki" || len(snap.Orgs) != 1 || !snap.Orgs[0].Personal {
		t.Fatalf("snapshot = %+v", snap)
	}
}

func TestOrgByIdentityAndBindMapRefusals(t *testing.T) {
	var paths []string
	client := offlineClient(t)
	client.cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/v1/orgs/by-identity/github/261954401":
			return response(http.StatusNotFound, `{}`), nil
		case "/v1/orgs/42/identities/github":
			return response(http.StatusConflict, `{}`), nil
		default:
			if r.Method == http.MethodPut {
				return response(http.StatusOK, `{"id":"42","name":"Acme","slug":"acme","domain":"","personal":false,"identities":[{"provider":"github","subject":"261954401","login":"acme"}]}`), nil
			}
			return response(http.StatusNotFound, `{}`), nil
		}
	})}
	if org, err := client.OrgByIdentity(context.Background(), "github", "261954401"); err != nil || org != nil {
		t.Fatalf("unbound identity = %+v, %v", org, err)
	}
	if _, err := client.BindOrgIdentity(context.Background(), "42", "github", "261954401", "acme", "7"); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("conflict err = %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("paths = %v", paths)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}
