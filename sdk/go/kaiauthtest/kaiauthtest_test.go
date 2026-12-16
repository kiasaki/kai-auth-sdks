package kaiauthtest

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kaiauth "github.com/kiasaki/kai-auth-sdks/sdk/go"
)

func TestFakeAnswersThePeopleItHolds(t *testing.T) {
	fake := NewFake()
	fake.Put(kaiauth.Snapshot{User: kaiauth.User{ID: "7", Name: "Ada"}, Orgs: []kaiauth.Org{{ID: "9", Role: kaiauth.RoleOwner}}})
	res := httptest.NewRecorder()
	fake.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/users/7", nil))
	var snap kaiauth.Snapshot
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &snap) != nil || snap.Orgs[0].ID != "9" {
		t.Fatalf("held person: %d %s", res.Code, res.Body)
	}
	res = httptest.NewRecorder()
	fake.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/users/8", nil))
	if res.Code != http.StatusNotFound {
		t.Fatalf("unknown person answered %d", res.Code)
	}
}

func TestFakeServesOrgIdentityLookupAndBind(t *testing.T) {
	fake := NewFake()
	fake.Put(kaiauth.Snapshot{
		User: kaiauth.User{ID: "7", Name: "Ada"},
		Orgs: []kaiauth.Org{{ID: "9", Name: "Acme", Role: kaiauth.RoleOwner, Personal: true}},
	})
	org, err := orgFromFake(fake, http.MethodGet, "/v1/orgs/by-identity/github/261954401", nil)
	if err != nil || org != nil {
		t.Fatalf("before bind: %+v %v", org, err)
	}
	res := httptest.NewRecorder()
	body := `{"subject":"261954401","login":"acme","actor_user_id":"7"}`
	req := httptest.NewRequest(http.MethodPut, "/v1/orgs/9/identities/github", strings.NewReader(body))
	fake.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("bind answered %d: %s", res.Code, res.Body)
	}
	org, err = orgFromFake(fake, http.MethodGet, "/v1/orgs/by-identity/github/261954401", nil)
	if err != nil || org == nil || org.ID != "9" || len(org.Identities) != 1 || org.Identities[0].Login != "acme" {
		t.Fatalf("after bind: %+v %v", org, err)
	}
	res = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/v1/orgs/9/identities/github", strings.NewReader(`{"subject":"999","login":"x","actor_user_id":"7"}`))
	fake.ServeHTTP(res, req)
	if res.Code != http.StatusConflict {
		t.Fatalf("second GitHub identity for one org answered %d", res.Code)
	}
	res = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/v1/orgs/9/identities/github", strings.NewReader(`{"subject":"261954401","login":"acme","actor_user_id":"8"}`))
	fake.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("non-admin bind answered %d", res.Code)
	}
}

func orgFromFake(fake *kaiauthtestFake, method, path string, body io.Reader) (*kaiauth.OrgInfo, error) {
	res := httptest.NewRecorder()
	fake.ServeHTTP(res, httptest.NewRequest(method, path, body))
	if res.Code == http.StatusNotFound {
		return nil, nil
	}
	if res.Code != http.StatusOK {
		return nil, errors.New(res.Body.String())
	}
	var org kaiauth.OrgInfo
	return &org, json.Unmarshal(res.Body.Bytes(), &org)
}

type kaiauthtestFake = Fake
