// SPDX-FileCopyrightText: 2026-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2026-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package auth0AuthApi

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/auth0/go-auth0/authentication"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

// sdkDomain extracts the canonical Auth0 domain for the SDK without a trailing
// slash or path, which would otherwise produce a double-slash issuer and JWKS URL.
func sdkDomain(rawURL string) (string, error) {
	u, err := url.Parse(authApi.NormalizeURL(rawURL))
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", errors.New("invalid Auth0 URL: missing hostname")
	}
	return u.Host, nil
}

// Setup prepares the pinned HTTP client and the Auth0 Authentication API client.
func (auth *Auth0AuthApi) Setup() error {
	log.Trace().Msg("auth0AuthApi.Setup()")
	if auth.pool == nil {
		pool, err := auth.ApiConfig.ApiInitPool()
		if err != nil {
			return err
		}
		auth.pool = pool
	}

	domain, err := sdkDomain(auth.ApiConfig.Url)
	if err != nil {
		return err
	}

	auth.requestOpts = nil
	if auth.UserConfig != nil && auth.UserConfig.ClientIp != "" {
		auth.requestOpts = []authentication.RequestOption{
			authentication.Header("auth0-forwarded-for", auth.UserConfig.ClientIp),
		}
	}

	auth0Api, err := authentication.New(
		context.Background(),
		domain,
		authentication.WithClient(auth.pool),
		authentication.WithClientID(auth.ProviderConfig.ClientId),
		authentication.WithClientSecret(auth.ProviderConfig.ClientSecret),
		authentication.WithNoRetries(),
	)
	if err != nil {
		return err
	}
	auth.auth0Api = auth0Api
	return nil
}

// only used by validator_test.go
// nolint:unused
func (auth *Auth0AuthApi) getPool() *http.Client {
	return auth.pool
}
