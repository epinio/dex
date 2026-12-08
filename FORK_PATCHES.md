# Epinio fork patches

Patches the Epinio fork of Dex carries on top of upstream `dexidp/dex`.
A patch lost in a rebase fails silently, so check every entry after each rebase.

## Rebase checklist

Run these steps on every rebase onto upstream `master`:

1. Rebase onto upstream `master`.
2. For each patch below, confirm every listed file still exists and the patch's
   hook is still in place (see the "Hooks" line).
3. Run `go build ./cmd/dex` and
   `go test ./server/ -vet=off -count=1 -run 'LoginThrottle|WrapPasswordConnector|HandlePassword_Throttled' -v`.
   `-vet=off` is needed because `go test` fails vet on code this fork does not
   change (non-constant format strings in `server/oauth2.go`). Run the full
   `go test ./server/ -vet=off -count=1` too, not only the password tests.
   `cmd/dex` tests do not compile at the moment (`cmd/dex/config_test.go`,
   unknown field `File` in `storage/sql.SQLite3`). That is also pre-existing.
4. Confirm `oauth2.passwordLoginThrottle` still reaches `server.Config` in
   `cmd/dex/serve.go`.
5. If a patch's upstream PR has merged, remove the patch from this list and
   drop the fork copy.
6. Record any conflict you resolve under that patch's entry, with the upstream
   commit it conflicted with.

## EPINIO-804: throttle failed password logins per username

- **Why:** Dex had no rate limiting on password logins. The browser login form
  and the OAuth2 password grant both call `PasswordConnector.Login`.
- **What:** Failed logins are counted per lowercase username. After
  `maxFailures` within `window`, each further failure waits `delay`. At most
  `maxDelayedAttempts` failed logins (default 64) can wait at the same time. A
  failure that arrives while all those slots are taken is rejected at once with
  HTTP 429, without waiting. The login form shows an error page. The password
  grant returns `temporarily_unavailable`. A successful login clears the count,
  and correct credentials are always accepted, including while the cap is full.
- **Files:**
  - `server/password_throttle.go` (throttle, delay cap, `ErrPasswordLoginRateLimited`)
  - `server/password_throttle_test.go`
  - `server/handlers.go` (maps `ErrPasswordLoginRateLimited` to 429 in the login form and the password grant)
  - `server/handlers_test.go` (`TestHandlePassword_Throttled`)
  - `server/server.go` (`Config.PasswordLoginThrottle`, `Server.passwordThrottle`,
    and wrapping in `OpenConnector`)
  - `cmd/dex/password_throttle.go` (parses and validates the config)
  - `cmd/dex/config.go` (`OAuth2.PasswordLoginThrottle`)
  - `cmd/dex/serve.go` (passes the config to the server)
- **Hooks:** `OpenConnector` calls `wrapPasswordConnector`. If that call is
  removed, the throttle silently stops applying.
- **Config:**
  ```yaml
  oauth2:
    passwordLoginThrottle:
      maxFailures: 10          # 0 = default (10); negative disables
      window: 15m              # default 15m; must be positive
      delay: 2s                # default 2s; must not be negative
      maxDelayedAttempts: 64   # 0 = default (64); must not be negative
  ```
  Invalid values stop Dex at startup with an error.
- **Behavior change:** enabled by default. Existing installs see a 2-second
  delay for failed logins once a username reaches 10 failures in 15 minutes.
  Put this in the release notes.
- **Limits:**
  - Counters are per process. They reset on restart and are not shared across
    replicas.
  - Counters are keyed by username only. Password spraying across many
    usernames is not covered.
  - The delay slows each waiting request. Over the delay cap, wrong passwords
    get an immediate 429 with no delay, so under high concurrency the overall
    guess rate is not capped. This is a known gap. A bounded wait for a free
    slot is the candidate fix, and it is not implemented yet.
  - Only password login is covered. The login page GET, refresh, and other
    token grants are not rate limited.
  - Changing a connector's config reopens it and resets its counters.
- **Upstream:** Not yet opened. The ticket's reference, `dexidp/dex#1970`, is an
  open issue about IP-based rate limiting for endpoints, not per-username
  password throttling, so it is not the right target as written. Open an
  upstream issue or PR for per-username password throttling and link it here,
  or record here why not.
