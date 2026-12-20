# AGENTS.md

Guidance for coding agents working on the `v3` branch of this repository.

## Scope

- `v3` provides a common MFA provider interface for OpenVPN authentication with Okta, Duo, Auth0, Cognito and Keycloak. The `v2` branch is the older Okta-only implementation; keep v2 compatibility names and architecture out of v3.
- Preserve existing configuration keys, provider behavior, and log formats unless a change explicitly requires otherwise.
- Treat authentication, TLS pinning, credential handling, and OpenVPN control-file behavior as security-sensitive.

## Repository layout

- `openvpn-plugin-auth.c`: C shared-object plugin loaded by OpenVPN. Forks a deferred worker, loads the Go c-shared library, and passes OpenVPN environment values to it.
- `lib/libauth-validator.go`: Go c-shared library / cgo bridge. Exports `AuthValidatorV3` and defines the `PluginEnv` mapping.
- `cmd/auth-validator/main.go`: standalone binary for OpenVPN script-plugin mode.
- `pkg/authApi/`: common `AuthApi` interface, `APIConfig`, `APIUserConfig`, `NormalizeURL`, TLS pinning in `ApiInitPool`, and `ParseError`.
- `pkg/oktaAuthApi/`: Okta Authentication API provider: preauth, TOTP/Push factors, push polling, allowed groups, and Okta config parsing.
- `pkg/duoAuthApi/`: Duo Authentication API provider: check/preauth, passcode auth, push device selection/fallback, and Duo config parsing.
- `pkg/auth0AuthApi/`: Auth0 Authentication API provider using the official `go-auth0` SDK: Resource Owner Password grant, OTP/OOB push MFA, and Auth0 config parsing.
- `pkg/cognitoAuthApi/`: Amazon Cognito User Pools provider using the official AWS SDK for Go v2: `USER_PASSWORD_AUTH` flow, `SOFTWARE_TOKEN_MFA` TOTP verification, `SELECT_MFA_TYPE` handling, optional `SECRET_HASH`, and Cognito config parsing.
- `pkg/keycloakAuthApi/`: Keycloak provider using standard Go `net/http` against the OIDC token endpoint: direct access grant (`grant_type=password`), optional client secret/scope, TOTP passcode sent as `otp`, and Keycloak config parsing.
- `pkg/validator/`: configuration/credential loading, password/TOTP parsing, control-file handling, provider selection, and the main authentication workflow.
- `pkg/OAtest/`: shared local TLS test server helper (uses `SO_REUSEPORT`).
- `testing/fixtures/`: JSON fixtures for Okta/Duo/Auth0/Cognito/Keycloak, validator INI/pinset/via-file fixtures, and test TLS certificate/key.
- `config/api.ini.inc`, `config/pinset.cfg`: example configuration and TLS public-key pin set.

## Build, test, and lint

Requirements: Go `>= 1.26`, GCC, Make. Lint additionally needs `golangci-lint` and `cppcheck`.

```bash
make plugin        # build build/libauth-validator.so and build/openvpn-plugin-auth.so
make binary        # build build/auth-validator
make all           # binary + plugin
make test          # Go tests with coverage
make coverage      # build/coverage.html
make golang-lint   # golangci-lint run
make cpp-lint      # build generated cgo header, then run cppcheck
make gcc-analyzer  # build generated cgo header, then run GCC -fanalyzer + strict warnings
make lint          # all lint targets
make clean
```

Run focused Go tests with, for example:

```bash
go test ./pkg/validator -run TestSetup -count=1
go test ./pkg/authApi -run TestApiInitPool -count=1
go test ./pkg/oktaAuthApi -run TestOktaSetup -count=1
go test ./pkg/duoAuthApi -run TestDuo -count=1
go test ./pkg/auth0AuthApi -run TestAuth0 -count=1
go test ./pkg/cognitoAuthApi -run TestCognito -count=1
go test ./pkg/keycloakAuthApi -run TestKeycloak -count=1
```

Testing notes:

- Tests must not contact real Okta, Duo, Keycloak, or other external services. Use fixtures and `gock` HTTP interception.
- `OAtest.StartTestHttpsServer(t, port)` serves the local test TLS certificate from `testing/fixtures/utils/`. Packages use distinct ports to avoid parallel test collisions: `authApi` 2444, `oktaAuthApi` 2445, `duoAuthApi` 2446, `validator` 2447, `auth0AuthApi` 2448, `cognitoAuthApi` 2449, `keycloakAuthApi` 2450. Keep new packages on distinct ports.
- `OAtest.TLSValidPinset` / `TLSInvalidPinset` correspond to the test certificate.
- Clean up temporary control files and environment variables with `t.Cleanup`/`t.Setenv`/`defer`.
- `pkg/validator/validator_test.go` uses a `go:linkname` bridge to `getPool`; keep provider unexported `getPool` helpers available for tests.
- `make cpp-lint` and `make gcc-analyzer` depend on `build/libauth-validator.so` because the build generates `build/libauth-validator.h`, which the C plugin includes.

## Configuration

Default config search paths include:

- `/etc/auth-validator/api.ini`
- `/etc/okta-auth-validator/api.ini`
- `/etc/openvpn/okta_openvpn.ini`
- `/etc/okta_openvpn.ini`
- `api.ini`
- `okta_openvpn.ini`
- `auth-validator.ini`

Default pinset paths include:

- `/etc/auth-validator/pinset.cfg`
- `/etc/okta-auth-validator/pinset.cfg`
- `/etc/openvpn/okta_pinset.cfg`
- `/etc/okta_pinset.cfg`
- `pinset.cfg`
- `okta_pinset.cfg`

`[General]` holds `LogLevel`, required `Provider` (`Okta`, `Duo`, `Auth0`, `Cognito` or `Keycloak`), required `Url`, and common options `UsernameSuffix`, `AllowUntrustedUsers`, `MFARequired`, `TOTPFallbackToPush`, and `PasscodeSeparator`.

`[OktaAPI]` holds `Token` (required for Okta), `AllowedGroups`, `MFAPushMaxRetries`, and `MFAPushDelaySeconds`.

`[DuoAPI]` holds `Ikey`, `Skey` (both required for Duo), and `Timeout` (default 30 seconds).

`[Auth0API]` holds `ClientId`, `ClientSecret` (both required for Auth0), optional `Realm`, `Audience`, `Scope`, and `MFAPushMaxRetries`/`MFAPushDelaySeconds` (defaults 20 and 3 seconds).

`[CognitoAPI]` holds `ClientId` and `Region` (both required for Cognito) and optional `ClientSecret` (required only for confidential application clients).

`[KeycloakAPI]` holds `ClientId` and `Realm` (both required for Keycloak) and optional `ClientSecret` (for confidential clients), `Scope`, and `OTPLength` (6 or 8, default 6). Keycloak `Url` is the base URL (optional path prefix such as `/auth` allowed) without query, fragment or user info.

Validation rules that must remain enforced:

- `Provider` must be `Okta`, `Duo`, `Auth0`, `Cognito` or `Keycloak`.
- `Url` is required.
- `PasscodeSeparator` must be empty or one byte/character long.
- Okta `Token` is required.
- Okta `MFAPushDelaySeconds` and `MFAPushMaxRetries` must be greater than `0`.
- Duo `Ikey` and `Skey` are required.
- Auth0 `ClientId` and `ClientSecret` are required.
- Auth0 `MFAPushDelaySeconds` and `MFAPushMaxRetries` must be greater than `0`.
- Cognito `ClientId` and `Region` are required.
- Cognito `Url` must be an HTTPS origin without path, query, fragment or user info.
- Keycloak `ClientId` and `Realm` are required.
- Keycloak `OTPLength` must be 6 or 8 (default 6).
- Keycloak `Url` must be HTTPS without query, fragment or user info; path prefix allowed.
- `AllowedGroups` entries are comma-separated and trimmed.
- Pinset lines are trimmed and comment/blank lines are ignored.

## Authentication and OpenVPN flow

1. `Setup` reads config, selects and configures the provider, loads credentials, loads the pinset, parses any passcode, calls `validator.api.Setup()` (provider `ApiInitPool` + provider client setup), and sets the log user.
2. In deferred/shared-object mode, credentials and `auth_control_file` arrive through `PluginEnv`, not necessarily the process environment.
3. In script mode, credentials come from `via-env` or `via-file`. When `AllowUntrustedUsers` is false and `common_name` is present, the certificate CommonName is the authenticated username in both modes. `untrusted_ip` populates `ClientIp` and is forwarded to the provider (`X-Forwarded-For` for Okta and Keycloak, `ipaddr` for Duo, `auth0-forwarded-for` for Auth0).
4. Okta flow: prechecks check allowed groups, preauth, then TOTP/Push verification; push uses `waitForPush` with configured delay/retries and cancels transactions on failure where appropriate.
5. Duo flow: `Check`, `Preauth`, then `allow`/`auth`/`deny`/`enroll` handling; `auth` uses passcode or push-capable devices sequentially with TOTP-to-push fallback when configured. Duo requests include `ipaddr` when `ClientIp` is set.
6. Auth0 flow: Resource Owner Password grant via `go-auth0`; an `mfa_required` error supplies `mfa_token`, then OTP verification (`mfa-otp` grant) or OOB challenge/polling (`mfa-oob` grant) is used, with optional TOTP-to-push fallback. Setup creates the SDK client via the shared pinned `ApiInitPool` client (`WithClient`), and all Auth0 requests carry `auth0-forwarded-for` when `ClientIp` is set.
7. Cognito flow: `InitiateAuth` with `USER_PASSWORD_AUTH`; `SOFTWARE_TOKEN_MFA` challenges are answered with `RespondToAuthChallenge` using the user's passcode, `SELECT_MFA_TYPE` selects `SOFTWARE_TOKEN_MFA` first, and `SECRET_HASH` is computed when `ClientSecret` is configured. Setup uses the AWS SDK for Go v2 client with the shared pinned `ApiInitPool` client, anonymous credentials, the configured HTTPS endpoint, and `NopRetryer` so authentication attempts are never retried automatically.
8. Keycloak flow: standard Go HTTP POST to `/realms/<realm>/protocol/openid-connect/token` using the direct access grant (`grant_type=password`), optional `client_secret`/`scope`, and the user's passcode as the `otp` form parameter. Setup builds the token URL from the base `Url` plus `Realm` and uses the shared pinned `ApiInitPool` client with redirects refused. TOTP only; push is not supported. `OTPLength` (6 or 8, default 6) controls how the validator splits the OpenVPN password into password and OTP. Keycloak returns the same `invalid_grant` response for unknown users, wrong passwords and missing/wrong OTP, so the client-visible error stays generic. When `MFARequired` is true, a supplied passcode alone is not proof of MFA (conditional OTP is ignored for users without an OTP credential); the provider requires the access or ID token's `amr` claim to contain `otp` and fails closed with `ErrMFARequired` otherwise.
9. Results go to the OpenVPN control file in deferred mode (`"1"` valid, `"0"` invalid), or process exit status in script mode.

Security and correctness invariants:

- TLS public-key pinning must be enforced on the probe connection and on every API transport TLS handshake (`VerifyConnection`), and must fail closed when no non-CA certificate is available. Okta, Duo, Auth0, Cognito and Keycloak use the shared `ApiInitPool`.
- `NormalizeURL` must keep explicit `http://`/`https://` handling and default scheme-less URLs to `https://`.
- Every deferred-mode failure path must write a negative result to the control file so OpenVPN does not wait indefinitely: setup failures, config/pinset/credential failures, provider setup failures, authentication errors, and C worker fork/`dlopen`/`dlsym`/allocation failures.
- The C plugin uses the double-fork technique; do not install or replace OpenVPN's `SIGCHLD` handler or reap unrelated children.
- Do not log or write credentials, provider secrets, the Okta SSWS API token, the Auth0 ClientSecret, the Cognito ClientSecret, or the Keycloak ClientSecret. Do not log Keycloak tokens, passwords, or OTP codes.
- Keep `MFAPushDelaySeconds` bounded above zero; `waitForPush` (Okta) and Auth0 push polling must sleep between polls.
- Never treat a supplied passcode as proof of Keycloak MFA: with `MFARequired`, require an `otp` entry in the token `amr` claim and reject when absent.
- Keep control-file permission checks intact; configuration and pinset files should remain readable only by root/OpenVPN, and credentials must not be written to disk in deferred mode.

## C plugin/lint conventions

- Exported OpenVPN entrypoints (`openvpn_plugin_min_version_required_v1`, `openvpn_plugin_open_v3`, `openvpn_plugin_func_v3`, `openvpn_plugin_close_v1`) are intentionally "unused" in the translation unit; keep their `// cppcheck-suppress unusedFunction` comments immediately before the function names. `make cpp-lint` uses `--inline-suppr`.
- `make gcc-analyzer` runs `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2 -fanalyzer -Werror`; new C warnings are CI failures.
- Do not suppress real dead code with file-wide cppcheck suppressions.
- C code uses `libauth-validator.so`, generated `libauth-validator.h`, and exported symbol `AuthValidatorV3`; keep these names aligned with `lib/libauth-validator.go` and the Makefile.

## Go conventions

- Providers implement `authApi.AuthApi`: `Setup`, `ParseConfig`, `GetApiConfig`, `GetUserConfig`, `Auth`.
- Auth0 uses `github.com/auth0/go-auth0` with `WithClient` (pinned transport), `WithNoRetries`, and client credentials; keep the SDK client on the shared pinned pool. Auth0 setup fetches `/.well-known/jwks.json` through the SDK for ID token validation.
- Cognito uses `github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider` with the shared pinned `ApiInitPool` client, `aws.AnonymousCredentials{}`, `aws.NopRetryer{}`, and `BaseEndpoint` constrained to an HTTPS origin. Never log tokens, passwords, ClientSecret or computed SECRET_HASH values; user-not-found and invalid-credentials errors share the same client-visible message to avoid username enumeration.
- Keycloak uses standard Go `net/http` (no gocloak SDK) against the OIDC token endpoint with the shared pinned `ApiInitPool` client, disabled redirects, and no automatic retries. Never log tokens, passwords, OTP codes, or ClientSecret; keep Keycloak `invalid_grant` responses generic to avoid username/MFA-stage enumeration. Keep Keycloak OTP length configurable via `OTPLength` (6 or 8); other providers keep the shared 6-digit default. `MFARequired` verifies an `otp` value in the JWT `amr` claim (access or ID token); configure the Keycloak AMR protocol mapper and OTP reference value `otp` in deployments using it.
- Use shared errors from `pkg/authApi` (`ErrPushFailed`, `ErrTOTPFailed`, `ErrMFAUnavailable`, `ErrMFARequired`, `ErrEnrollNeeded`, `ErrPreauthUnknownStatus`) where applicable; keep error strings lowercase and wrap underlying errors with `%w`.
- Preserve the existing `[auth-validator:<session-uuid>]` log format and username attribution after `setLogUser`.
- Run `gofmt`, `go vet ./...`, and `golangci-lint run ./...` before committing.
- Prefer `t.Setenv`/`t.Cleanup` in new tests; avoid leaking environment variables or temporary files between tests.
