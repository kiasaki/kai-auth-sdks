# kai auth SDKs

## What this is

The public Go client libraries for kai-auth. They are source in this monorepo
(`sdks/auth/`) and are published to the read-only mirror
`github.com/kiasaki/kai-auth-sdks`; nothing here may depend on the server, and
nothing secret belongs here.

## Where things are

| Path | What |
| --- | --- |
| `sdk/go/` | the Go client (`package kaiauth`), its tests and `README.md` |
| `auth/app/oidc_test.go` | the end-to-end test with kai-auth's server, run in the same commit |
| `.github/workflows/sdk-auth.yml` | the SDK test/publish workflow |

## Verify

```sh
make -C sdks/auth test-ci     # gofmt, go vet and go test
make -C sdks/auth test-race   # go tests with -race; weekly in CI
make -C sdks/auth test        # both
make verify                   # sdks/auth/** also selects every consumer
```

Focused loop: `cd sdks/auth && go test ./... -run TestName`. The workflow
`.github/workflows/sdk-auth.yml` runs `make test-ci` on pushes/PRs and `make
test-race` on its schedule.

## Local setup

Uses the repo Go toolchain (`make doctor`). No database or browser fixture is
needed; the server's end-to-end test uses its own PostgreSQL fixture. The public
mirror is never edited or pushed to by hand.

## Invariants

- A client change and its consumers' changes land in one commit: every service's
  `go.mod` replaces the module with `sdks/auth`, and kai-auth's end-to-end
  tests (`auth/app/oidc_test.go`) run against it in that commit.
- A push to the monorepo's `main` publishes this directory's split history to the
  mirror's `main`. A release is a monorepo tag `sdks/auth/vX.Y.Z`, published to the
  mirror as `vX.Y.Z`; never move a tag.
- Follow the root `AGENTS.md` landing policy and never edit or push to the
  `kiasaki/kai-auth-sdks` mirror.

## Deploy

There is no service deployment here. Pushing `main` that touches `sdks/auth/**`
tests and publishes the mirror; a tag `sdks/auth/vX.Y.Z` publishes a release.

## Known limits

External OAuth providers are not exercised by this SDK's tests; the auth service's
provider harness covers the callback path.
