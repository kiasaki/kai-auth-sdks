package kaiauth

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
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
