// SPDX-FileCopyrightText: 2026-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2026-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package cognitoAuthApi

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

// sdkEndpoint normalizes the configured Cognito endpoint and ensures it only
// contains a scheme and host.
func sdkEndpoint(rawURL string) (string, error) {
	u, err := url.ParseRequestURI(authApi.NormalizeURL(rawURL))
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("invalid auth API URL: unsupported scheme, must be https")
	}
	if u.Host == "" {
		return "", errors.New("invalid auth API URL: missing hostname")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("invalid auth API URL: must not contain a path, query, fragment or user info")
	}
	return "https://" + u.Host, nil
}

// Setup prepares the pinned HTTP client and the Cognito Identity Provider
// client.
func (auth *CognitoAuthApi) Setup() error {
	log.Trace().Msg("cognitoAuthApi.Setup()")
	if auth.ProviderConfig == nil || auth.ProviderConfig.Region == "" {
		return errors.New("missing param Region")
	}

	endpoint, err := sdkEndpoint(auth.ApiConfig.Url)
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

	auth.client = cognitoidentityprovider.New(cognitoidentityprovider.Options{
		Region:       auth.ProviderConfig.Region,
		BaseEndpoint: aws.String(endpoint),
		HTTPClient:   auth.pool,
		// InitiateAuth and RespondToAuthChallenge are unauthenticated user
		// pool operations: never resolve AWS credentials or sign requests.
		Credentials: aws.AnonymousCredentials{},
		// Avoid duplicate authentication attempts and MFA submissions.
		Retryer: aws.NopRetryer{},
	})
	return nil
}

// getPool returns the configured HTTP client for tests.
func (auth *CognitoAuthApi) getPool() *http.Client {
	return auth.pool
}
