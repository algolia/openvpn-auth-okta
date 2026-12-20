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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

const maxKeycloakResponseBytes = 1 << 20

type ProviderApiConfig struct {
	// Keycloak OIDC client ID
	ClientId string

	// Optional Keycloak client secret for confidential clients
	ClientSecret string

	// Keycloak realm containing the OpenVPN users
	Realm string

	// Optional OIDC scope (for example "openid profile email")
	Scope string

	// Number of digits in Keycloak OTP codes (6 or 8, default 6)
	OTPLength int
}

type KeycloakAuthApi struct {
	ApiConfig      *authApi.APIConfig
	UserConfig     *authApi.APIUserConfig
	ProviderConfig *ProviderApiConfig
	pool           *http.Client
	tokenURL       string
}

type keycloakTokenResponse struct {
	AccessToken      string `json:"access_token"`
	IDToken          string `json:"id_token"`
	TokenType        string `json:"token_type"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func New() *KeycloakAuthApi {
	return &KeycloakAuthApi{
		ApiConfig: &authApi.APIConfig{
			Provider:            "Keycloak",
			AllowUntrustedUsers: false,
			MFARequired:         false,
			TOTPFallbackToPush:  false,
		},
		UserConfig: &authApi.APIUserConfig{},
	}
}

func (auth *KeycloakAuthApi) GetApiConfig() *authApi.APIConfig {
	return auth.ApiConfig
}

func (auth *KeycloakAuthApi) GetUserConfig() *authApi.APIUserConfig {
	return auth.UserConfig
}

func parseKeycloakErrorResponse(body []byte) keycloakTokenResponse {
	var response keycloakTokenResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return keycloakTokenResponse{}
	}
	return response
}

// jwtHasAMRValue decodes a JWT payload and reports whether its RFC 8176 "amr"
// claim contains value. The token was received over the pinned TLS connection;
// this check proves which authenticators Keycloak reports as completed.
func jwtHasAMRValue(token, value string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		AMR json.RawMessage `json:"amr"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || len(claims.AMR) == 0 {
		return false
	}
	var values []string
	if err := json.Unmarshal(claims.AMR, &values); err != nil {
		var single string
		if err := json.Unmarshal(claims.AMR, &single); err != nil {
			return false
		}
		values = []string{single}
	}
	for _, method := range values {
		if strings.EqualFold(strings.TrimSpace(method), value) {
			return true
		}
	}
	return false
}

func tokenHasOTPProof(response keycloakTokenResponse) bool {
	for _, token := range []string{response.IDToken, response.AccessToken} {
		if token != "" && jwtHasAMRValue(token, "otp") {
			return true
		}
	}
	return false
}

func mapKeycloakError(status int, response keycloakTokenResponse) error {
	code := strings.TrimSpace(response.Error)
	description := strings.TrimSpace(response.ErrorDescription)
	switch code {
	case "invalid_grant":
		switch {
		case description == "" || strings.EqualFold(description, "Invalid user credentials"):
			// Keycloak uses the same response for an unknown user, a wrong
			// password, a missing OTP and a wrong OTP. Keep the message generic
			// to avoid username or MFA-stage enumeration.
			log.Debug().Msg("Keycloak authentication rejected: invalid credentials")
			return errors.New("keycloak authentication failed: invalid credentials")
		case strings.EqualFold(description, "Account is not fully set up"):
			log.Warn().Msg("Keycloak account is not fully set up")
			return errors.New("keycloak authentication failed: account is not fully set up")
		case strings.EqualFold(description, "Account disabled"):
			log.Warn().Msg("Keycloak account disabled")
			return errors.New("keycloak authentication failed: account disabled")
		default:
			log.Debug().Msgf("Keycloak authentication rejected: invalid_grant: %s", description)
			return fmt.Errorf("keycloak authentication failed: invalid_grant: %s", description)
		}
	case "invalid_client":
		log.Debug().Msg("Keycloak authentication rejected: invalid client credentials")
		return errors.New("keycloak authentication failed: invalid client credentials")
	case "unauthorized_client":
		log.Debug().Msg("Keycloak authentication rejected: client not allowed for direct access grants")
		return errors.New("keycloak authentication failed: client not allowed for direct access grants")
	default:
		if code != "" {
			if description != "" {
				log.Debug().Msgf("Keycloak authentication failed: %s: %s", code, description)
				return fmt.Errorf("keycloak authentication failed: %s: %s", code, description)
			}
			log.Debug().Msgf("Keycloak authentication failed: %s", code)
			return fmt.Errorf("keycloak authentication failed: %s", code)
		}
		log.Debug().Msgf("Keycloak authentication failed: unexpected HTTP status %d", status)
		return fmt.Errorf("keycloak authentication failed: unexpected HTTP status %d", status)
	}
}

func (auth *KeycloakAuthApi) tokenForm() url.Values {
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("client_id", auth.ProviderConfig.ClientId)
	if auth.ProviderConfig.ClientSecret != "" {
		form.Set("client_secret", auth.ProviderConfig.ClientSecret)
	}
	form.Set("username", auth.UserConfig.Username)
	form.Set("password", auth.UserConfig.Password)
	if auth.ProviderConfig.Scope != "" {
		form.Set("scope", auth.ProviderConfig.Scope)
	}
	if auth.UserConfig.Passcode != "" {
		// Keycloak's direct grant OTP validator reads the "otp" form parameter
		// (with "totp" kept as a legacy fallback).
		form.Set("otp", auth.UserConfig.Passcode)
	}
	return form
}

// Auth authenticates the user against Keycloak's OIDC token endpoint using the
// direct access grant. When a passcode is supplied it is sent as the Keycloak
// OTP form parameter.
func (auth *KeycloakAuthApi) Auth() error {
	log.Trace().Msg("keycloakAuthApi.Auth()")
	log.Info().Msg("Authenticating")

	if auth.ProviderConfig == nil || auth.ProviderConfig.ClientId == "" {
		return errors.New("missing param ClientId")
	}
	if auth.ProviderConfig.Realm == "" {
		return errors.New("missing param Realm")
	}
	if auth.pool == nil || auth.tokenURL == "" {
		return errors.New("keycloak authentication client is not initialized")
	}
	if auth.UserConfig == nil {
		return errors.New("missing user config")
	}

	hasPasscode := auth.UserConfig.Passcode != ""
	if hasPasscode {
		log.Info().Msg("Running Keycloak TOTP MFA")
	}

	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		auth.tokenURL,
		strings.NewReader(auth.tokenForm().Encode()),
	)
	if err != nil {
		return fmt.Errorf("keycloak authentication request failed: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if auth.UserConfig.ClientIp != "" {
		req.Header.Set("X-Forwarded-For", auth.UserConfig.ClientIp)
	}

	resp, err := auth.pool.Do(req)
	if err != nil {
		log.Error().Msgf("Keycloak authentication failed: %s", err)
		return fmt.Errorf("keycloak authentication failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeycloakResponseBytes+1))
	if err != nil {
		log.Error().Msgf("Keycloak authentication response read failed: %s", err)
		return fmt.Errorf("keycloak authentication response read failed: %w", err)
	}
	if len(body) > maxKeycloakResponseBytes {
		log.Error().Msg("Keycloak authentication response is too large")
		return errors.New("keycloak authentication response is too large")
	}

	if resp.StatusCode != http.StatusOK {
		return mapKeycloakError(resp.StatusCode, parseKeycloakErrorResponse(body))
	}

	var tokenResponse keycloakTokenResponse
	if err := json.Unmarshal(body, &tokenResponse); err != nil {
		log.Error().Msgf("Keycloak authentication failed: invalid response: %s", err)
		return fmt.Errorf("keycloak authentication failed: invalid response: %w", err)
	}
	if tokenResponse.Error != "" {
		return mapKeycloakError(resp.StatusCode, tokenResponse)
	}
	if tokenResponse.AccessToken == "" && tokenResponse.IDToken == "" {
		return errors.New("keycloak authentication returned no token")
	}
	if auth.ApiConfig.MFARequired {
		if !hasPasscode {
			log.Warn().Msg("allowed without MFA but MFA is required - rejected")
			return authApi.ErrMFARequired
		}
		// A supplied passcode alone does not prove Keycloak verified it: with
		// the default conditional-OTP direct-grant flow, Keycloak ignores the
		// "otp" parameter for users without an OTP credential and still issues
		// a token. Require the token's amr claim to prove OTP was completed.
		if !tokenHasOTPProof(tokenResponse) {
			log.Warn().Msg("MFA is required but Keycloak token has no otp amr claim - rejected")
			return authApi.ErrMFARequired
		}
	}
	log.Info().Msg("Access authorized")
	return nil
}
