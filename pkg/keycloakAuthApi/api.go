// SPDX-FileCopyrightText: 2026-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2026-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package keycloakAuthApi

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

// keycloakTokenURL builds the Keycloak OIDC token endpoint from the base URL
// and realm. The configured URL may include a path prefix (for example
// /auth for legacy deployments, or a reverse-proxy prefix).
func keycloakTokenURL(rawURL, realm string) (string, error) {
	u, err := url.Parse(authApi.NormalizeURL(rawURL))
	if err != nil {
		return "", fmt.Errorf("invalid auth API URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("invalid auth API URL: unsupported scheme, must be https")
	}
	if u.Hostname() == "" {
		return "", errors.New("invalid auth API URL: missing hostname")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("invalid auth API URL: must not contain query, fragment or user info")
	}
	if strings.Contains(u.EscapedPath(), "%") {
		return "", errors.New("invalid auth API URL: path must not contain percent-encoded characters")
	}
	for segment := range strings.SplitSeq(strings.Trim(u.Path, "/"), "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("invalid auth API URL: path must not contain dot segments")
		}
	}
	if realm == "" {
		return "", errors.New("missing param Realm")
	}
	if realm == "." || realm == ".." || strings.ContainsAny(realm, "/?#%\\") {
		return "", errors.New("invalid keycloak realm")
	}
	tokenURL, err := url.JoinPath(u.String(), "realms", realm, "protocol/openid-connect/token")
	if err != nil {
		return "", fmt.Errorf("invalid auth API URL: %w", err)
	}
	return tokenURL, nil
}

func rejectKeycloakRedirect(_ *http.Request, _ []*http.Request) error {
	return errors.New("keycloak authentication refused redirect")
}

// GetOTPLength returns the configured Keycloak OTP digit count.
func (auth *KeycloakAuthApi) GetOTPLength() int {
	if auth.ProviderConfig == nil || auth.ProviderConfig.OTPLength == 0 {
		return authApi.DefaultPasscodeLength
	}
	return auth.ProviderConfig.OTPLength
}

// Setup prepares the shared pinned HTTP client and the Keycloak token URL.
func (auth *KeycloakAuthApi) Setup() error {
	log.Trace().Msg("keycloakAuthApi.Setup()")
	if auth.ProviderConfig == nil || auth.ProviderConfig.ClientId == "" {
		return errors.New("missing param ClientId")
	}
	if auth.ProviderConfig.Realm == "" {
		return errors.New("missing param Realm")
	}
	if auth.ProviderConfig.OTPLength != 0 && !validOTPLength(auth.ProviderConfig.OTPLength) {
		return errors.New("invalid param OTPLength: must be 6 or 8")
	}

	tokenURL, err := keycloakTokenURL(auth.ApiConfig.Url, auth.ProviderConfig.Realm)
	if err != nil {
		return err
	}

	if auth.pool == nil {
		pool, err := auth.ApiConfig.ApiInitPool()
		if err != nil {
			return err
		}
		auth.pool = pool
	}
	// Never forward credentials (password, OTP, client secret) across a
	// redirect. Keycloak's token endpoint should answer directly.
	auth.pool.CheckRedirect = rejectKeycloakRedirect
	auth.tokenURL = tokenURL
	return nil
}

// getPool returns the configured HTTP client for tests.
func (auth *KeycloakAuthApi) getPool() *http.Client {
	return auth.pool
}
