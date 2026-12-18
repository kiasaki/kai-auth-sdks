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

func TestDeviceAuthorizationAndTokenSubject(t *testing.T) {
	var forms []string
	var authHeaders []string
	client := offlineClient(t)
	client.cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			return response(http.StatusOK, `{"issuer":"https://account.example.test","authorization_endpoint":"https://account.example.test/oidc/authorize","token_endpoint":"https://account.example.test/oidc/token","jwks_uri":"https://account.example.test/oidc/keys","userinfo_endpoint":"https://account.example.test/oidc/userinfo","device_authorization_endpoint":"https://account.example.test/oidc/device_authorization"}`), nil
		case "/oidc/device_authorization":
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			_ = r.ParseForm()
			forms = append(forms, "start:"+r.Form.Get("scope"))
			return response(http.StatusOK, `{"device_code":"dev-1","user_code":"ABCD-EFGH","verification_uri":"https://account.example.test/device","verification_uri_complete":"https://account.example.test/device?user_code=ABCD-EFGH","expires_in":600,"interval":5}`), nil
		case "/oidc/token":
			_ = r.ParseForm()
			forms = append(forms, r.Form.Get("grant_type")+":"+r.Form.Get("device_code"))
			if r.Form.Get("device_code") == "pending" {
				return response(http.StatusBadRequest, `{"error":"authorization_pending"}`), nil
			}
			return response(http.StatusOK, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`), nil
		case "/oidc/userinfo":
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			if r.Header.Get("Authorization") != "Bearer at-1" {
				return response(http.StatusUnauthorized, `{}`), nil
			}
			return response(http.StatusOK, `{"sub":"42"}`), nil
		}
		return response(http.StatusNotFound, `{}`), nil
	})}

	auth, err := client.StartDeviceAuthorization(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if auth.UserCode != "ABCD-EFGH" || auth.VerificationURI != "https://account.example.test/device" || auth.Interval != 5 {
		t.Fatalf("authorization = %+v", auth)
	}
	if _, err := client.PollDeviceToken(context.Background(), "pending"); err == nil {
		t.Fatal("pending poll succeeded")
	} else {
		var deviceErr *DeviceTokenError
		if !errors.As(err, &deviceErr) || !deviceErr.Pending() {
			t.Fatalf("pending error = %v", err)
		}
	}
	token, err := client.PollDeviceToken(context.Background(), "dev-1")
	if err != nil || token.AccessToken != "at-1" {
		t.Fatalf("token = %+v, %v", token, err)
	}
	subject, err := client.TokenSubject(context.Background(), "at-1")
	if err != nil || subject != "42" {
		t.Fatalf("subject = %q, %v", subject, err)
	}
	if _, err := client.TokenSubject(context.Background(), "wrong"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong token error = %v", err)
	}
	if len(authHeaders) != 3 || !strings.HasPrefix(authHeaders[0], "Basic ") || authHeaders[1] != "Bearer at-1" || authHeaders[2] != "Bearer wrong" {
		t.Fatalf("auth headers = %v", authHeaders)
	}
	if len(forms) != 3 || forms[0] != "start:openid profile email" || forms[1] != "urn:ietf:params:oauth:grant-type:device_code:pending" {
		t.Fatalf("forms = %v", forms)
	}
}

func TestPublicDeviceClientSendsItsIDAndNoSecret(t *testing.T) {
	var forms []string
	var authHeaders []string
	client, err := NewDeviceClient("https://account.example.test/", "kai-bot-device", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			return response(http.StatusOK, `{"issuer":"https://account.example.test","authorization_endpoint":"https://account.example.test/oidc/authorize","token_endpoint":"https://account.example.test/oidc/token","jwks_uri":"https://account.example.test/oidc/keys","userinfo_endpoint":"https://account.example.test/oidc/userinfo","device_authorization_endpoint":"https://account.example.test/oidc/device_authorization"}`), nil
		case "/oidc/device_authorization":
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			_ = r.ParseForm()
			forms = append(forms, r.Form.Get("client_id")+"|"+r.Form.Get("client_secret"))
			return response(http.StatusOK, `{"device_code":"dev-1","user_code":"ABCD-EFGH","verification_uri":"https://account.example.test/device","expires_in":600,"interval":5}`), nil
		case "/oidc/token":
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			_ = r.ParseForm()
			forms = append(forms, r.Form.Get("client_id")+"|"+r.Form.Get("client_secret"))
			return response(http.StatusOK, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`), nil
		}
		return response(http.StatusNotFound, `{}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartDeviceAuthorization(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PollDeviceToken(context.Background(), "dev-1"); err != nil {
		t.Fatal(err)
	}
	if len(authHeaders) != 2 || authHeaders[0] != "" || authHeaders[1] != "" {
		t.Fatalf("public device flow sent Authorization: %v", authHeaders)
	}
	if len(forms) != 2 || forms[0] != "kai-bot-device|" || forms[1] != "kai-bot-device|" {
		t.Fatalf("public device forms = %v", forms)
	}
	if _, err := NewDeviceClient("", "id", nil); err == nil {
		t.Fatal("NewDeviceClient accepted an empty issuer")
	}
}
