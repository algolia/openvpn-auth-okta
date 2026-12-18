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
	"fmt"
	"net/http"
	"time"

	"github.com/auth0/go-auth0/authentication"
	"github.com/auth0/go-auth0/authentication/mfa"
	"github.com/auth0/go-auth0/authentication/oauth"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

type ProviderApiConfig struct {
	// Auth0 application client ID
	ClientId string

	// Auth0 application client secret
	ClientSecret string

	// Optional Auth0 connection realm
	Realm string

	// Optional API audience
	Audience string

	// Optional OAuth scope
	Scope string

	// Number of OOB push verification polls
	MFAPushMaxRetries int

	// Delay in seconds between OOB push verification polls
	MFAPushDelaySeconds int
}

type Auth0AuthApi struct {
	ApiConfig      *authApi.APIConfig
	UserConfig     *authApi.APIUserConfig
	ProviderConfig *ProviderApiConfig
	pool           *http.Client
	auth0Api       *authentication.Authentication
	sleep          func(time.Duration)
}

const auth0SlowDownIncrement = 5 * time.Second

func New() *Auth0AuthApi {
	return &Auth0AuthApi{
		ApiConfig: &authApi.APIConfig{
			Provider:            "Auth0",
			AllowUntrustedUsers: false,
			MFARequired:         false,
			TOTPFallbackToPush:  false,
		},
		UserConfig: &authApi.APIUserConfig{},
	}
}

func (auth *Auth0AuthApi) GetApiConfig() *authApi.APIConfig {
	return auth.ApiConfig
}

func (auth *Auth0AuthApi) GetUserConfig() *authApi.APIUserConfig {
	return auth.UserConfig
}

func (auth *Auth0AuthApi) requestOptions() []authentication.RequestOption {
	if auth.UserConfig.ClientIp == "" {
		return nil
	}
	return []authentication.RequestOption{
		authentication.Header("auth0-forwarded-for", auth.UserConfig.ClientIp),
	}
}

func describeAuth0Error(err error) string {
	var apiErr *authentication.Error
	if errors.As(err, &apiErr) {
		if apiErr.Message != "" {
			return fmt.Sprintf("%s: %s", apiErr.Err, apiErr.Message)
		}
		return apiErr.Err
	}
	return err.Error()
}

func (auth *Auth0AuthApi) sleepFor(delay time.Duration) {
	if delay <= 0 {
		return
	}
	if auth.sleep != nil {
		auth.sleep(delay)
		return
	}
	time.Sleep(delay)
}

func hasToken(tokens *oauth.TokenSet) bool {
	return tokens != nil && (tokens.AccessToken != "" || tokens.IDToken != "")
}

func (auth *Auth0AuthApi) verifyTOTP(mfaToken string) error {
	log.Trace().Msg("auth0AuthApi.verifyTOTP()")
	log.Info().Msg("Running Auth0 TOTP Auth")
	tokens, err := auth.auth0Api.MFA.VerifyWithOTP(
		context.Background(),
		mfa.VerifyWithOTPRequest{
			MFAToken: mfaToken,
			OTP:      auth.UserConfig.Passcode,
		},
		auth.requestOptions()...,
	)
	if err != nil {
		log.Debug().Msgf("Auth0 TOTP MFA authentication failed: %s", describeAuth0Error(err))
		return fmt.Errorf("Auth0 TOTP MFA authentication failed: %s, %w",
			describeAuth0Error(err),
			authApi.ErrTOTPFailed)
	}
	if !hasToken(tokens) {
		return fmt.Errorf("Auth0 TOTP MFA returned no token, %w", authApi.ErrTOTPFailed)
	}
	log.Info().Msg("Access authorized")
	return nil
}

func (auth *Auth0AuthApi) selectPushAuthenticator(mfaToken string) (string, error) {
	log.Trace().Msg("auth0AuthApi.selectPushAuthenticator()")
	authenticators, err := auth.auth0Api.MFA.ListAuthenticators(
		context.Background(),
		mfaToken,
		auth.requestOptions()...,
	)
	if err != nil {
		var apiErr *authentication.Error
		if errors.As(err, &apiErr) {
			log.Debug().Msgf("Auth0 Push MFA authenticator lookup failed: %s", describeAuth0Error(err))
			return "", fmt.Errorf("no Auth0 Push MFA available: %s, %w",
				describeAuth0Error(err),
				authApi.ErrMFAUnavailable)
		}
		return "", fmt.Errorf("Auth0 Push MFA authenticator lookup failed: %w", err)
	}
	for _, authenticator := range authenticators {
		if !authenticator.Active || authenticator.AuthenticatorType != "oob" {
			continue
		}
		channel := authenticator.OOBChannel
		if channel == "" {
			// Auth0 still returns the deprecated plural field in authenticator lists.
			channel = authenticator.OOBChannels //nolint:staticcheck
		}
		if channel == "auth0" {
			return authenticator.ID, nil
		}
	}
	return "", fmt.Errorf("no Auth0 Push MFA available, %w", authApi.ErrMFAUnavailable)
}

func (auth *Auth0AuthApi) verifyPush(mfaToken string) error {
	log.Trace().Msg("auth0AuthApi.verifyPush()")
	log.Info().Msg("Running Auth0 Push MFA")
	authenticatorID, err := auth.selectPushAuthenticator(mfaToken)
	if err != nil {
		return err
	}
	challenge, err := auth.auth0Api.MFA.Challenge(
		context.Background(),
		mfa.ChallengeRequest{
			MFAToken:        mfaToken,
			ChallengeType:   "oob",
			AuthenticatorID: authenticatorID,
		},
		auth.requestOptions()...,
	)
	if err != nil {
		var apiErr *authentication.Error
		if errors.As(err, &apiErr) {
			log.Debug().Msgf("Auth0 Push MFA challenge failed: %s", describeAuth0Error(err))
			return fmt.Errorf("no Auth0 Push MFA available: %s, %w",
				describeAuth0Error(err),
				authApi.ErrMFAUnavailable)
		}
		return fmt.Errorf("Auth0 Push MFA challenge failed: %w", err)
	}
	if challenge == nil || challenge.OOBCode == "" {
		return fmt.Errorf("Auth0 Push MFA challenge returned no OOB code, %w", authApi.ErrPushFailed)
	}
	if challenge.BindingMethod == "prompt" {
		return fmt.Errorf("Auth0 Push MFA requires a binding code which is not supported, %w",
			authApi.ErrPushFailed)
	}

	delay := time.Duration(auth.ProviderConfig.MFAPushDelaySeconds) * time.Second
	for attempt := 0; attempt < auth.ProviderConfig.MFAPushMaxRetries; attempt++ {
		tokens, err := auth.auth0Api.MFA.VerifyWithOOB(
			context.Background(),
			mfa.VerifyWithOOBRequest{
				MFAToken: mfaToken,
				OOBCode:  challenge.OOBCode,
			},
			auth.requestOptions()...,
		)
		if err == nil {
			if hasToken(tokens) {
				log.Info().Msg("Access authorized")
				return nil
			}
			return fmt.Errorf("Auth0 Push MFA returned no token, %w", authApi.ErrPushFailed)
		}

		var apiErr *authentication.Error
		if errors.As(err, &apiErr) {
			switch apiErr.Err {
			case "authorization_pending":
				if attempt == auth.ProviderConfig.MFAPushMaxRetries-1 {
					break
				}
				auth.sleepFor(delay)
				continue
			case "slow_down":
				delay += auth0SlowDownIncrement
				if attempt == auth.ProviderConfig.MFAPushMaxRetries-1 {
					break
				}
				auth.sleepFor(delay)
				continue
			case "invalid_grant", "access_denied", "expired_token":
				log.Debug().Msgf("Auth0 Push MFA denied: %s", describeAuth0Error(err))
				return fmt.Errorf("Auth0 Push MFA denied: %s, %w",
					describeAuth0Error(err),
					authApi.ErrPushFailed)
			default:
				log.Debug().Msgf("Auth0 Push MFA failed: %s", describeAuth0Error(err))
				return fmt.Errorf("Auth0 Push MFA authentication failed: %s, %w",
					describeAuth0Error(err),
					authApi.ErrPushFailed)
			}
		} else {
			return fmt.Errorf("Auth0 Push MFA authentication failed: %w", err)
		}
	}

	return fmt.Errorf("Auth0 Push MFA timed out, %w", authApi.ErrPushFailed)
}

func (auth *Auth0AuthApi) validateUserMFA(mfaToken string) error {
	log.Trace().Msg("auth0AuthApi.validateUserMFA()")
	if auth.UserConfig.Passcode != "" {
		if err := auth.verifyTOTP(mfaToken); err != nil {
			if !auth.ApiConfig.TOTPFallbackToPush {
				return err
			}
			log.Warn().Msg("TOTP MFA failed, falling back to Push MFA")
		} else {
			return nil
		}
	}
	return auth.verifyPush(mfaToken)
}

// Auth authenticates the user against the Auth0 Authentication API using the
// Resource Owner Password grant and verifies OTP or OOB push MFA if required.
func (auth *Auth0AuthApi) Auth() error {
	log.Trace().Msg("auth0AuthApi.Auth()")
	log.Info().Msg("Authenticating")

	tokens, err := auth.auth0Api.OAuth.LoginWithPassword(
		context.Background(),
		oauth.LoginWithPasswordRequest{
			Username: auth.UserConfig.Username,
			Password: auth.UserConfig.Password,
			Realm:    auth.ProviderConfig.Realm,
			Audience: auth.ProviderConfig.Audience,
			Scope:    auth.ProviderConfig.Scope,
		},
		oauth.IDTokenValidationOptions{},
		auth.requestOptions()...,
	)
	if err != nil {
		var apiErr *authentication.Error
		if errors.As(err, &apiErr) && apiErr.Err == "mfa_required" {
			mfaToken := apiErr.GetMFAToken()
			if mfaToken == "" {
				return errors.New("Auth0 MFA required without mfa_token")
			}
			log.Debug().Msg("Auth0 MFA required")
			if err := auth.validateUserMFA(mfaToken); err != nil {
				log.Error().Msgf("%s", err)
				return err
			}
			return nil
		}
		log.Error().Msgf("Auth0 authentication failed: %s", describeAuth0Error(err))
		return fmt.Errorf("Auth0 authentication failed: %s", describeAuth0Error(err))
	}

	if !hasToken(tokens) {
		return errors.New("Auth0 authentication returned no token")
	}
	if auth.ApiConfig.MFARequired {
		log.Warn().Msg("allowed without MFA but MFA is required - rejected")
		return authApi.ErrMFARequired
	}
	log.Info().Msg("Access authorized")
	return nil
}
