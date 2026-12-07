# Epinio fork patches

Patches the Epinio fork of Dex carries on top of upstream `dexidp/dex`.
A patch lost in a rebase fails silently, so check every entry after each rebase.

## Rebase checklist

Run these steps on every rebase onto upstream `master`:

1. Rebase onto upstream `master`.
2. For each patch below, confirm every listed file still exists and the patch's
   hook is still in place (see the "Hooks" line).
3. Run `go vet ./server/` and `go test ./server/ -count=1`.
   Run `-run 'Throttle|HandlePassword'` for the password patches.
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
  `maxFailures` within `window`, each further failure waits `delay`. Waiting
  failures are capped at 64 concurrent; over the cap, a failure is rejected
  without waiting. A successful login clears the count, and correct credentials
  are always accepted.
- **Files:**
  - `server/password_throttle.go`
  - `server/password_throttle_test.go`
  - `server/handlers_test.go` (`TestHandlePassword_Throttled`)
  - `server/server.go` (`Config.PasswordLoginThrottle`, `Server.passwordThrottle`,
    and wrapping in `OpenConnector`)
  - `cmd/dex/password_throttle.go`
  - `cmd/dex/config.go` (`OAuth2.PasswordLoginThrottle`)
  - `cmd/dex/serve.go` (passes the config to the server)
- **Hooks:** `OpenConnector` calls `wrapPasswordConnector`. If that call is
  removed, the throttle silently stops applying.
- **Config:**
  ```yaml
  oauth2:
    passwordLoginThrottle:
      maxFailures: 10   # 0 = default (10); negative disables
      window: 15m       # default 15m
      delay: 2s         # default 2s
  ```
- **Behavior change:** enabled by default. Existing installs see a 2-second
  delay for failed logins once a username reaches 10 failures in 15 minutes.
  Put this in the release notes.
- **Limits:**
  - Counters are per process. They reset on restart and are not shared across
    replicas.
  - Counters are keyed by username only. Password spraying across many
    usernames is not covered.
  - The delay slows each request but does not cap the overall attempt rate.
    Concurrency is capped at 64 waiting requests.
  - Only password login is covered. The login page GET, refresh, and other
    token grants are not rate limited.
  - Changing a connector's config reopens it and resets its counters.
- **Upstream:** Not yet opened. The ticket's reference, `dexidp/dex#1970`, needs
  checking: a review says it is about IP-based rate limiting, not per-username
  password throttling. Open an upstream PR, or record here why not.
