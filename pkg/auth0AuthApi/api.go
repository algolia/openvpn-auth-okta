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
	"net/http"

	"github.com/auth0/go-auth0/authentication"
	"github.com/phuslu/log"
)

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

	auth0Api, err := authentication.New(
		context.Background(),
		auth.ApiConfig.Url,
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
