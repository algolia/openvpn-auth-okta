# AGENTS.md

Guidance for coding agents working on the `v2` line of this repository.

## Scope

- `v2` is the Okta-only authentication plugin. The `v3` branch adds a common MFA provider interface for Okta and Duo; do not port v3-only abstractions into v2 unless requested.
- Keep changes focused and preserve existing public configuration formats and log formats.
- Treat authentication, TLS pinning, credential handling, and OpenVPN control-file behavior as security-sensitive.

## Repository layout

- `openvpn-plugin-auth-okta.c`: C shared-object plugin loaded by OpenVPN. Forks a deferred worker, loads the Go c-shared library, and passes OpenVPN environment values to it.
- `lib/libokta-auth-validator.go`: Go c-shared library / cgo bridge. Exports `OktaAuthValidatorV2` and the deprecated `OktaAuthValidator`.
- `cmd/okta-auth-validator/main.go`: standalone binary for OpenVPN script-plugin mode.
- `pkg/validator/`: configuration and credential loading, password/TOTP parsing, control-file handling, and the main `Authenticate` workflow.
- `pkg/oktaApiAuth/`: Okta Authentication API client, MFA factor handling, push polling, group checks, and TLS public-key pinning.
- `testing/fixtures/`: JSON fixtures, validator INI/pinset/via-file fixtures, and test TLS certificate/key.
- `config/api.ini.inc`, `config/pinset.cfg`: example configuration and TLS public-key pin set.

## Build, test, and lint

Requirements: Go `>= 1.26`, GCC, Make. Lint additionally needs `golangci-lint` and `cppcheck`.

```bash
make plugin        # build build/libokta-auth-validator.so and build/openvpn-plugin-auth-okta.so
make binary        # build build/okta-auth-validator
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
go test ./pkg/oktaApiAuth -run TestInitPool -count=1
```

Testing notes:

- Tests must not contact real Okta or external services. Use the existing JSON fixtures and `gock` HTTP interception.
- `pkg/validator` tests use the local test TLS fixtures under `testing/fixtures/` and generated control files; clean them up with `t.Cleanup` or `defer`.
- Package tests use distinct local ports/resources and must remain safe for `go test ./...`.
- `pkg/validator/validator_test.go` uses a `go:linkname` bridge to `getPool`; keep the unexported helper in `pkg/oktaApiAuth` available for tests.
- `make cpp-lint` and `make gcc-analyzer` depend on `build/libokta-auth-validator.so` because the build generates `build/libokta-auth-validator.h`, which the C plugin includes.

## Configuration

Default config search paths include:

- `/etc/okta-auth-validator/api.ini`
- `/etc/openvpn/okta_openvpn.ini`
- `/etc/okta_openvpn.ini`
- `api.ini`
- `okta_openvpn.ini`

Default pinset paths include:

- `/etc/okta-auth-validator/pinset.cfg`
- `/etc/openvpn/okta_pinset.cfg`
- `/etc/okta_pinset.cfg`
- `pinset.cfg`
- `okta_pinset.cfg`

`[General]` holds `LogLevel`. `[OktaAPI]` holds required `Url`/`Token` plus optional settings such as `UsernameSuffix`, `AllowUntrustedUsers`, `AllowedGroups`, `MFARequired`, `TOTPFallbackToPush`, `PasscodeSeparator`, `MFAPushMaxRetries`, and `MFAPushDelaySeconds`.

Validation rules that must remain enforced:

- `Url` and `Token` are required.
- `PasscodeSeparator` must be empty or one byte/character long.
- `MFAPushDelaySeconds` and `MFAPushMaxRetries` must be greater than `0`.
- `AllowedGroups` entries are comma-separated and trimmed.
- Pinset lines are trimmed and comment/blank lines are ignored.

## Authentication and OpenVPN flow

1. `Setup` finds and loads config, credentials, pinset, and initializes the HTTPS client.
2. In deferred/shared-object mode, credentials and `auth_control_file` arrive through `PluginEnv`, not necessarily the process environment.
3. In script mode, credentials come from `via-env` or `via-file`. When `AllowUntrustedUsers` is false and `common_name` is present, the certificate CommonName is the authenticated username in both modes. `untrusted_ip` becomes the `X-Forwarded-For` value when present.
4. `pkg/oktaApiAuth` performs preauth, allowed-group check, TOTP/Push factor verification, and push polling (`waitForPush`).
5. Results go to the OpenVPN control file in deferred mode (`"1"` valid, `"0"` invalid), or process exit status in script mode.

Security and correctness invariants:

- TLS public-key pinning must be enforced on the probe connection and on every API transport TLS handshake (`VerifyConnection`), and must fail closed when no non-CA certificate is available. Do not weaken or bypass the pin check.
- Every deferred-mode failure path must write a negative result to the control file so OpenVPN does not wait indefinitely: setup failures, config/pinset/credential failures, initialization failures, authentication errors, and C worker fork/`dlopen`/`dlsym`/allocation failures.
- The C plugin uses the double-fork technique; do not install or replace OpenVPN's `SIGCHLD` handler or reap unrelated children.
- Do not log or write credentials or the SSWS API token.
- Keep `MFAPushDelaySeconds` bounded above zero; `waitForPush` must sleep between Okta polls.
- Keep control-file permission checks intact; configuration and pinset files should remain readable only by root/OpenVPN, and credentials must not be written to disk in deferred mode.

## C plugin/lint conventions

- Exported OpenVPN entrypoints (`openvpn_plugin_min_version_required_v1`, `openvpn_plugin_open_v3`, `openvpn_plugin_func_v3`, `openvpn_plugin_close_v1`) are intentionally "unused" in the translation unit; keep their `// cppcheck-suppress unusedFunction` comments immediately before the function names. `make cpp-lint` uses `--inline-suppr`.
- `make gcc-analyzer` runs `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2 -fanalyzer -Werror`; new C warnings are CI failures.
- Do not suppress real dead code with file-wide cppcheck suppressions.
- C code uses the exported `OPENVPN_EXPORT` macro and the generated `libokta-auth-validator.h`; do not hardcode a different shared-library name.

## Go conventions

- Keep error strings lowercase and wrap underlying errors with `%w` where callers/tests rely on unwrapping.
- Preserve the existing `[okta-auth-validator:<session-uuid>]` log format and username attribution after `setLogUser`.
- Run `gofmt`, `go vet ./...`, and `golangci-lint run ./...` before committing.
- Prefer `t.Setenv`/`t.Cleanup` in new tests; avoid leaking environment variables or temporary files between tests.
