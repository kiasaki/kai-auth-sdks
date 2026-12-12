package kaiauthtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
