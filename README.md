![Release](https://img.shields.io/github/v/release/algolia/openvpn-auth-okta.svg)
![Go version](https://img.shields.io/github/go-mod/go-version/algolia/openvpn-auth-okta.svg)
[![Go Reference](https://pkg.go.dev/badge/gopkg.in/algolia/openvpn-auth-okta.v3.svg)](https://pkg.go.dev/gopkg.in/algolia/openvpn-auth-okta.v3)
![CI status](https://github.com/algolia/openvpn-auth-okta/actions/workflows/ci.yml/badge.svg)
![Coverage](https://img.shields.io/badge/Coverage-94.5%25-brightgreen)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](https://opensource.org/licenses/MPL-2.0)

# Introduction

This offers a set of lib and binary to authenticate users against extenal auth providers (as of today [Okta Authentication API](https://developer.okta.com/docs/reference/api/authn/), [Duo Authentication API](https://duo.com/docs/authapi), [Auth0 Authentication API](https://auth0.com/docs/api/authentication), [Amazon Cognito User Pools API](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-identity-pools.html) and [Keycloak OpenID Connect](https://www.keycloak.org/securing-apps/oidc-layers)), with support for MFA (TOTP or PUSH only).
It also offers a plugin for OpenVPN (Community Edition) using the lib mentionned above.

> :exclamation: Note: The plugin does not work with OpenVPN Access Server (OpenVPN-AS)

# Requirements

The plugin requires that OpenVPN Community Edition to be configured or used in one the following ways:

1. OpenVPN can be configured to call plugins via a deferred call (aka `Shared Object Plugin` mode) or call the binary directly (aka `Script Plugin` mode).
2. By default, OpenVPN clients *must* authenticate using client SSL certificates.
3. If authenticating requires MFA, the end user will authenticate by appending their six-digit MFA TOTP to the end of its password or by validating Push notifications.

For TOTP, if a user's password is `correcthorsebatterystaple` and their six-digit MFA TOTP is `123456`, the user should use `correcthorsebatterystaple123456` as the password for their OpenVPN client. You can also set `PasscodeSeparator` (a single character) to require a separator between the password and the TOTP, for example `correcthorsebatterystaple|123456`.

# Installation

## Install the OpenVPN Auth plugin

You have three options to install the OpenVPN Auth plugin:

### 1.  Use pre-built packages from repositories

Thanks to the [OpenSUSE Build Service](https://build.opensuse.org/) packages are available for multiple distros: CentOS, Debian, Fedora, openSUSE, Ubuntu.

Choose the proper instructions for your Linux distribution [here](https://software.opensuse.org/download/package?package=openvpn-auth&project=home%3AAlgolia%3AOSS).

#### Packages are available for

- CentOS (amd64, arm64): `8`, `8 Stream`
- CentOS (amd64, arm64, ppc64le): `9 Stream`, `10 Stream`
- Fedora (amd64, arm64): `38`, `39`, `40`
- Fedora (amd64, arm64, ppc64le): `41`, `42`
- Mageia (amd64, arm64): `8`, `9`
- openSUSE (amd64, arm64, ppc64le): `15.4`, `15.5`, `15.6`, `Tumbleweed`
- Debian (amd64, arm64): `Buster` (10)
- Debian (amd64, arm64, ppc64le): `Bullseye` (11), `Bookworm` (12)
- Raspbian(armv7l): `10`, `11`, `12`
- Ubuntu (amd64, arm64): `Lunar Lobster` (23.04), `Mantic Minotaur` (23.10), `Oracular Oriole` (24.10)
- Ubuntu (amd64, arm64, ppc64le): `Focal Fossa` (20.04), `Jammy Jellyfish` (22.04), `Noble Numbat` (24.04)

### 2.  For default setups, use `sudo make install` to run the install for you

Build requirements:

- gcc
- golang (>= 1.26)
- make

If you have a default OpenVPN setup, where plugins are stored in `/usr/lib/openvpn/plugins` and configuration files are stored in `/etc/auth-validator`, then you can use the `make install` command to install the OpenVPN Auth plugin:

```shell
sudo make install
```

### 3.  For custom setups, follow the manual installation instructions below

#### Compile the plugin

Build requirements:

- gcc
- golang (>= 1.26)
- make

Compile the plugin from this directory using this command:

```shell
make plugin
```

Compile the Golang binary from this repository using this command:

```shell
make binary
```

#### Manually installing the OpenVPN Auth plugin

If you have a custom setup, follow the instructions below to install the C plugin and Golang library that constitute the OpenVPN plugin Auth.

#### Manually installing the C Plugin

To manually install the C plugin, copy the `build/openvpn-plugin-auth.so` file to the location where your OpenVPN plugins are stored and the `libauth-validator.so` file to your system libdir.

#### Manually installing the Golang binary

To manually install the binary, copy the `auth-validator` to your system bin dir; the `pinset.cfg`, and `api.ini` files to the location where your OpenVPN plugin scripts are stored.

## Make sure that OpenVPN has a tempory directory

In OpenVPN, the "deferred plugin" model requires the use of temporary files to work. It is recommended that these temporary files are stored in a directory that only OpenVPN has access to. The default location for this directory is `/etc/openvpn/tmp`. If this directory doesn't exist, create it using this command:

```shell
sudo mkdir /etc/openvpn/tmp
```

Use the [chown](https://en.wikipedia.org/wiki/Chown) and [chmod](https://en.wikipedia.org/wiki/Chmod) commands to set permissions approprate to your setup (The user that runs OpenVPN should be owner and only writer).

# Configuration

## Configure the OpenVPN Auth plugin

The OpenVPN Auth plugin is configured using the `api.ini` file. You **must** update this file with the configuration options for your Auth provider organization for the plugin to work.

If you installed the OpenVPN Auth plugin to the default location, run this command to edit your configuration file.

```shell
sudo $EDITOR /etc/auth-validator/api.ini
```
> :warning: As this file contains your auth provider credentials, please ensure it has limited permissions (should only be readable by root or the user running OpenVPN) !

See [api.ini](https://github.com/algolia/openvpn-auth-okta/blob/v3/config/api.ini.inc) for configuration options.

The MFA provider is selected with the `Provider` option in the `[General]` section (`Okta`, `Duo`, `Auth0`, `Cognito`, or `Keycloak`):

- For **Okta**, configure the `[OktaAPI]` section (`Token`, and optionally `AllowedGroups`, `MFAPushMaxRetries`, `MFAPushDelaySeconds`).
- For **Duo**, configure the `[DuoAPI]` section (`Ikey`, `Skey`, and optionally `Timeout`).
- For **Auth0**, configure the `[Auth0API]` section (`ClientId`, `ClientSecret`, and optionally `Realm`, `Audience`, `Scope`, `MFAPushMaxRetries`, `MFAPushDelaySeconds`). Auth0 uses the Resource Owner Password grant and, when MFA is required, TOTP or OOB push notification verification.
- For **Cognito**, configure the `[CognitoAPI]` section (`ClientId`, `Region`, and optionally `ClientSecret`) and set `Url` to the user pool endpoint (`https://cognito-idp.<region>.amazonaws.com`). Cognito uses the `USER_PASSWORD_AUTH` flow and TOTP (`SOFTWARE_TOKEN_MFA`); push MFA is not supported.
- For **Keycloak**, configure the `[KeycloakAPI]` section (`ClientId`, `Realm`, and optionally `ClientSecret`, `Scope`, `OTPLength`) and set `Url` to the Keycloak base URL (`https://keycloak.example.com`, optional `/auth` path prefix allowed). Keycloak uses the standard OIDC token endpoint direct access grant (`grant_type=password`) and sends the passcode as the `otp` form parameter. Enable Direct Access Grants on the client and configure the realm's Direct Grant flow to require OTP for MFA users. Confidential clients use `ClientSecret`; leave it empty for public clients. `OTPLength` selects the OTP digit count (6 or 8, default 6) and must match the realm's OTP policy; it is used to split the OpenVPN password field into password and OTP. Push MFA is not supported. When `MFARequired` is `true`, the provider requires the returned access or ID token's `amr` claim to include `otp`; configure the Keycloak AMR protocol mapper for the client/client scope and ensure OTP authentication reports reference value `otp`, otherwise logins fail closed with `MFARequired`.

Common options such as `Url`, `UsernameSuffix`, `AllowUntrustedUsers`, `MFARequired`, `TOTPFallbackToPush` and `PasscodeSeparator` are set in the `[General]` section.

For Okta and Auth0, `MFAPushMaxRetries` and `MFAPushDelaySeconds` must both be greater than `0`. `PasscodeSeparator` must be empty or a single character long.

## Configure OpenVPN to use the C `Shared Object Plugin`

Set up OpenVPN to call the Auth plugin by adding the following lines to your OpenVPN `server.conf` configuration file:

```ini
plugin openvpn-plugin-auth.so
tmp-dir "/etc/openvpn/tmp"
```

The default location for the OpenVPN configuration file is `/etc/openvpn/server.conf`.  
This method is considered the safest as no credential is exported to a process environment or written to disk.

## Resource usage and DoS protections

Each deferred authentication attempt starts a short-lived worker process. The worker maps `libauth-validator.so` (about 13 MB on disk, with text and read-only pages shared via the kernel page cache), then uses roughly 15-20 MB of private memory while authenticating. Push MFA attempts can keep a worker alive for `MFAPushMaxRetries * MFAPushDelaySeconds` seconds.

Because OpenVPN invokes the plugin for every authentication attempt, an unauthenticated peer can cause worker processes and outbound provider API calls. Limit exposure at the OpenVPN and OS layers:

- Set `--max-clients` to a value matching the server capacity instead of leaving OpenVPN's high default. This bounds concurrent sessions attempting authentication.
- Shorten `--hand-window` (for example `hand-window 30`) so incomplete TLS handshakes are dropped sooner.
- Require client certificates when your PKI allows it (`verify-client-cert require`) to reject clients before plugin authentication.
- Keep `MFAPushMaxRetries` and `MFAPushDelaySeconds` as low as your MFA flow tolerates.
- Apply service resource limits (for example systemd `LimitNPROC`, `MemoryMax`, `TasksMax`, or `ulimit`) and monitor process counts and provider API errors.
- Consider `--auth-gen-token` if you rely on TLS renegotiation and want to avoid repeated plugin authentication.

Example server configuration limits:

```ini
max-clients 100
hand-window 30
```

## Do not compress or pack plugin artifacts

The build already strips symbols and debug information (`-s -w`). Do not apply UPX or other runtime compression/packing to `libauth-validator.so`, `auth-validator`, or `openvpn-plugin-auth.so`:

- The deferred worker loads `libauth-validator.so` per authentication. A packed shared object must be decompressed per worker into private memory instead of sharing file-backed pages through the page cache, increasing CPU and memory use.
- Packing can break Go c-shared relocations/runtime metadata and ELF hardening (RELRO/NX) and makes `dlopen` failures harder to diagnose.
- The on-disk 13 MB size is not copied per login; keeping the artifact uncompressed is faster and more memory-efficient under concurrency.

## Configure OpenVPN to use the binary in `Script Plugin` mode

Set up OpenVPN to call the Golang binary by adding the following lines to your OpenVPN `server.conf` configuration file:

```ini
# "via-file" method
auth-user-pass-verify /usr/bin/auth-validator via-file
tmp-dir "/etc/openvpn/tmp"
```
> :exclamation: it is strongly advised when using the via file method, that the tmp-dir is located on a tmpfs filesystem (so that the user's credentials never reach the disk). Systemd can help for that:

```shell
VUSER=openvpn
echo "d /run/openvpn/tmp 1750 ${VUSER} root" | sudo tee /etc/tmpfiles.d/openvpn-tmp.conf
sudo systemd-tmpfiles  --create /etc/tmpfiles.d/openvpn-tmp.conf
```

```ini
# "via-env" method
auth-user-pass-verify /usr/bin/auth-validator via-env
tmp-dir "/etc/openvpn/tmp"
```

When `AllowUntrustedUsers` is `false` (the default), the client certificate `common_name` is used as the provider username in both `via-env` and `via-file` modes. Enable `AllowUntrustedUsers` only if client-supplied usernames should be trusted. The client IP from OpenVPN's `untrusted_ip` environment variable is forwarded to the provider in both modes (`X-Forwarded-For` for Okta and Keycloak, `ipaddr` for Duo, `auth0-forwarded-for` for Auth0).

Please check the OpenVPN [manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-0/#options) for security considerations regarding this mode.

# Log outputs

Outputs have been designed to be easily parsable, you'll find 2 different formats depending on wether the username has been set or not, ie:

Before
```
Thu Dec 21 03:41:28 2023 [auth-validator:4dd5f892-c51d-43bf-94c7-87b25b81707e](ERROR): Initpool failure
```

After
```
Thu Dec 21 03:41:28 2023 [auth-validator:50bc833a-dcea-4337-9d73-41af17371c4e](INFO): [dade.murphy@example.com] Authenticating
```

A grok pattern could be:
```
DATESTAMP_OKTA %{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{YEAR}
%{DATESTAMP_OKTA:timestamp} \[auth-validator:%{UUID:session_id}\]\(%{LOGLEVEL:level}\):(%{SPACE}\[((%{EMAILADDRESS:username})|(%{EMAILLOCALPART:username}))\])? %{GREEDYDATA:message}
```

# Useful links

- [OpenVPN: Using alternative authentication methods](https://openvpn.net/community-resources/using-alternative-authentication-methods/)
- [OpenVPN 2.4 manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-4/)
- [Openvpn multi-auth sample plugin code](https://github.com/OpenVPN/openvpn/blob/master/sample/sample-plugins/defer/multi-auth.c)
- Okta:
  - [Okta API - PreAuth](https://developer.okta.com/docs/reference/api/authn/#primary-authentication-with-public-application)
  - [Okta API - Auth with TOTP MFA](https://developer.okta.com/docs/reference/api/authn/#verify-totp-factor)
  - [Okta API - Auth with Push MFA](https://developer.okta.com/docs/reference/api/authn/#verify-push-factor)
- Duo:
  - [Duo Api - PreAuth](https://duo.com/docs/authapi#preauth)
  - [Duo Api - Auth](https://duo.com/docs/authapi#auth)
  - [Go bindings for the Duo APIs](https://github.com/duosecurity/duo_api_golang)
- Auth0:
  - [Auth0 API - Resource Owner Password](https://auth0.com/docs/api/authentication#resource-owner-password)
  - [Auth0 API - MFA OTP](https://auth0.com/docs/api/authentication#verify-with-one-time-password-otp-)
  - [Go SDK for Auth0 APIs](https://github.com/auth0/go-auth0)
- Amazon Cognito:
  - [Cognito User Pools API - InitiateAuth](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_InitiateAuth.html)
  - [Cognito User Pools API - RespondToAuthChallenge](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html)
  - [AWS SDK for Go v2 - Cognito Identity Provider](https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider)
- Keycloak:
  - [Keycloak - Securing applications and services with OpenID Connect](https://www.keycloak.org/securing-apps/oidc-layers)
  - [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html)

# Contact

Updates or corrections to this document are very welcome. Feel free to send me [pull requests](https://help.github.com/articles/using-pull-requests/) with suggestions or open issues.
