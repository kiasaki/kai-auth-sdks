# kai-auth-sdks

Client libraries for signing people into a Kai app through
[kai-auth](https://account.kai.cafe), the one Kai account. The server is
private; these libraries are public so any app and its CI fetch them like any
other module.

## Go

```sh
go get github.com/kiasaki/kai-auth-sdks
```

```go
import kaiauth "github.com/kiasaki/kai-auth-sdks/sdk/go"

auth, err := kaiauth.New(kaiauth.Config{
	Issuer:       "https://account.kai.cafe",
	ClientID:     "kai-ssh",
	ClientSecret: secret, // printed once by `kai-auth clients add`
	PublicURL:    "https://ssh.kai.cafe",
	Secret:       appSecret,
	DB:           db, // run kaiauth.Schema in the app's migrations
	OnSignIn: func(ctx context.Context, id *kaiauth.Identity) error {
		return upsertShadowRows(ctx, id)
	},
})
auth.Routes(mux)              // GET /auth/login, /auth/callback, /auth/logout
handler := auth.Middleware(mux)
```

`New` makes no request. kai-auth's discovery document is read when the first
sign-in starts, so an app boots, and keeps serving signed-in pages from its
cached identities, while kai-auth is unreachable.

In a handler, `kaiauth.FromContext(ctx)` is the signed-in person: `User`,
every org they belong to with their role (`Orgs`), and the active `Org`.
`Org.IsAdmin()` is true for owners and admins. The identity is re-read from
kai-auth at most once a minute, so a removed member or a "sign out everywhere"
reaches the app within that minute.

- `auth.SwitchOrg(ctx, identity, orgID)` changes this browser's active org.
- `auth.CSRFToken(identity)` is the value the SPA sends as `X-Kai-CSRF`;
  `auth.CSRFValid(r)` checks it.
- `kaiauth.LoginURL(path)` is where a signed-out page sends the browser.
- `auth.ManageURL(orgID)` is kai-auth's page for an org's members (the `#org-<id>` section on its settings page); `ManageURL("")` is the account page.
- `auth.User`, `auth.Org` and `auth.Members` call kai-auth's service API.

A Go handler test signs a request in without kai-auth:
`r.WithContext(kaiauth.WithIdentity(r.Context(), identity))`.

A browser walk runs the real middleware instead: `kaiauthtest.NewFake()`
answers kai-auth's service API for the people it is given (point the app's
`Issuer` at it), and `kaiauthtest.StartSession` writes the session a sign-in
would have, returning the cookie value.

## Versions

The source lives in `sdks/auth/` of the Kai monorepo, next to kai-auth and the
apps that use it; this repository is a mirror published from there, so do not
open changes against it. A release is tagged `vX.Y.Z` here when the monorepo
tags `sdks/auth/vX.Y.Z`. kai-auth's end-to-end tests run the client against
the real provider in the same commit as every change.
