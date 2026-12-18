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
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/h2non/gock.v1"
)

var pin = []string{OAtest.TLSValidPinset}

const (
	testTLSPort   = "2448"
	auth0Endpoint = "https://" + OAtest.TLSHost + ":" + testTLSPort
	clientID      = "client-id"
	clientSecret  = "client-secret"
	username      = "dade.murphy@example.com"
	password      = "test_password"
	passcode      = "987654"
	ip            = "1.2.3.4"
	mfaToken      = "mfa-token"
)

type auth0Request struct {
	method       string
	path         string
	form         map[string]string
	jsonPayload  map[string]string
	headers      map[string]string
	httpStatus   int
	responseFile string
}

type auth0Test struct {
	testName       string
	mfaRequired    bool
	passcode       string
	realm          string
	audience       string
	scope          string
	fallback       bool
	pushRetries    int
	pushDelay      int
	expectedSleeps []time.Duration
	requests       []auth0Request
	errMsg         string
	errIs          error
}

func formBody(form map[string]string) string {
	vals := url.Values{}
	for k, v := range form {
		vals.Set(k, v)
	}
	return "^" + regexp.QuoteMeta(vals.Encode()) + "$"
}

func mockAuth0Request(req auth0Request) {
	l := gock.New(auth0Endpoint)
	switch req.method {
	case http.MethodPost:
		l = l.Post(req.path)
	default:
		l = l.Get(req.path)
	}
	if len(req.jsonPayload) > 0 {
		l = l.MatchType("application/json").JSON(req.jsonPayload)
	} else if len(req.form) > 0 {
		l = l.MatchType("application/x-www-form-urlencoded").BodyString(formBody(req.form))
	}
	if len(req.headers) > 0 {
		for k, v := range req.headers {
			l = l.MatchHeader(k, v)
		}
	}
	l.Reply(req.httpStatus).File(fmt.Sprintf("../../testing/fixtures/auth0Api/%s", req.responseFile))
}

func commonAuth0Test(authTests []auth0Test, t *testing.T) {
	defer gock.Off()
	OAtest.StartTestHttpsServer(t, testTLSPort)
	for _, test := range authTests {
		t.Run(test.testName, func(t *testing.T) {
			gock.Clean()
			gock.CleanUnmatchedRequest()
			gock.Flush()

			apiCfg := &authApi.APIConfig{
				Url:                 auth0Endpoint,
				UsernameSuffix:      "example.com",
				AssertPin:           pin,
				MFARequired:         test.mfaRequired,
				AllowUntrustedUsers: true,
				TOTPFallbackToPush:  test.fallback,
			}
			userCfg := &authApi.APIUserConfig{
				Username: username,
				Password: password,
				Passcode: test.passcode,
				ClientIp: ip,
			}
			providerCfg := &ProviderApiConfig{
				ClientId:            clientID,
				ClientSecret:        clientSecret,
				Realm:               test.realm,
				Audience:            test.audience,
				Scope:               test.scope,
				MFAPushMaxRetries:   3,
				MFAPushDelaySeconds: 1,
			}
			if test.pushRetries > 0 {
				providerCfg.MFAPushMaxRetries = test.pushRetries
			}
			if test.pushDelay > 0 {
				providerCfg.MFAPushDelaySeconds = test.pushDelay
			}

			pool, err := apiCfg.ApiInitPool()
			require.NoError(t, err)
			gock.InterceptClient(pool)

			gock.New(auth0Endpoint).
				Get("/.well-known/jwks.json").
				Reply(http.StatusOK).
				JSON(map[string]any{"keys": []any{}})

			for _, req := range test.requests {
				mockAuth0Request(req)
			}

			var sleeps []time.Duration
			a := &Auth0AuthApi{
				ApiConfig:      apiCfg,
				UserConfig:     userCfg,
				ProviderConfig: providerCfg,
				pool:           pool,
				sleep:          func(d time.Duration) { sleeps = append(sleeps, d) },
			}
			require.NoError(t, a.Setup())

			gock.DisableNetworking()
			err = a.Auth()
			if test.errMsg != "" {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			} else if test.errIs != nil {
				assert.ErrorIs(t, err, test.errIs)
			} else {
				assert.NoError(t, err)
			}
			if test.expectedSleeps != nil {
				assert.Equal(t, test.expectedSleeps, sleeps)
			}
			assert.False(t, gock.HasUnmatchedRequest(), "Gock has unmatched requests")
			assert.False(t, gock.IsPending(), "Pending Gock requests")
			assert.True(t, gock.IsDone(), "Gock is not done")
		})
	}
}

func loginRequest(status int, file string) auth0Request {
	return auth0Request{
		method: http.MethodPost,
		path:   "/oauth/token",
		form: map[string]string{
			"grant_type":    "password",
			"username":      username,
			"password":      password,
			"client_id":     clientID,
			"client_secret": clientSecret,
		},
		headers:      map[string]string{"auth0-forwarded-for": ip},
		httpStatus:   status,
		responseFile: file,
	}
}

func TestAuth0AuthLogin(t *testing.T) {
	authTests := []auth0Test{
		{
			testName: "Login success",
			requests: []auth0Request{
				loginRequest(http.StatusOK, "token_success.json"),
			},
		},
		{
			testName:    "Login success without MFA when MFA required",
			mfaRequired: true,
			requests: []auth0Request{
				loginRequest(http.StatusOK, "token_success.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName: "Invalid credentials",
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "invalid_credentials.json"),
			},
			errMsg: "Auth0 authentication failed: invalid_grant: Wrong email or password.",
		},
		{
			testName: "Login with realm, audience and scope",
			realm:    "my-connection",
			audience: "https://api.example.com",
			scope:    "openid profile",
			requests: []auth0Request{
				{
					method: http.MethodPost,
					path:   "/oauth/token",
					form: map[string]string{
						"grant_type":    "http://auth0.com/oauth/grant-type/password-realm",
						"realm":         "my-connection",
						"username":      username,
						"password":      password,
						"audience":      "https://api.example.com",
						"scope":         "openid profile",
						"client_id":     clientID,
						"client_secret": clientSecret,
					},
					headers:      map[string]string{"auth0-forwarded-for": ip},
					httpStatus:   http.StatusOK,
					responseFile: "token_success.json",
				},
			},
		},
	}
	commonAuth0Test(authTests, t)
}

func otpRequest(status int, file string) auth0Request {
	return auth0Request{
		method: http.MethodPost,
		path:   "/oauth/token",
		form: map[string]string{
			"grant_type":    "http://auth0.com/oauth/grant-type/mfa-otp",
			"mfa_token":     mfaToken,
			"otp":           passcode,
			"client_id":     clientID,
			"client_secret": clientSecret,
		},
		headers:      map[string]string{"auth0-forwarded-for": ip},
		httpStatus:   status,
		responseFile: file,
	}
}

func challengeRequest(status int, file string) auth0Request {
	return auth0Request{
		method: http.MethodPost,
		path:   "/mfa/challenge",
		jsonPayload: map[string]string{
			"mfa_token":      mfaToken,
			"challenge_type": "oob",
			"client_id":      clientID,
			"client_secret":  clientSecret,
		},
		headers:      map[string]string{"auth0-forwarded-for": ip},
		httpStatus:   status,
		responseFile: file,
	}
}

func oobRequest(status int, file string) auth0Request {
	return auth0Request{
		method: http.MethodPost,
		path:   "/oauth/token",
		form: map[string]string{
			"grant_type":    "http://auth0.com/oauth/grant-type/mfa-oob",
			"mfa_token":     mfaToken,
			"oob_code":      "oob-code",
			"client_id":     clientID,
			"client_secret": clientSecret,
		},
		headers:      map[string]string{"auth0-forwarded-for": ip},
		httpStatus:   status,
		responseFile: file,
	}
}

func TestAuth0AuthMFA(t *testing.T) {
	authTests := []auth0Test{
		{
			testName: "TOTP MFA success",
			passcode: passcode,
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				otpRequest(http.StatusOK, "otp_success.json"),
			},
		},
		{
			testName: "TOTP MFA invalid code",
			passcode: passcode,
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				otpRequest(http.StatusForbidden, "otp_invalid.json"),
			},
			errIs: authApi.ErrTOTPFailed,
		},
		{
			testName:       "TOTP MFA failure falls back to Push",
			passcode:       passcode,
			fallback:       true,
			expectedSleeps: []time.Duration{time.Second},
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				otpRequest(http.StatusForbidden, "otp_invalid.json"),
				challengeRequest(http.StatusOK, "challenge_oob.json"),
				oobRequest(http.StatusBadRequest, "oob_pending.json"),
				oobRequest(http.StatusOK, "oob_success.json"),
			},
		},
		{
			testName:       "Push MFA slow_down increases polling interval",
			pushRetries:    4,
			expectedSleeps: []time.Duration{time.Second, 6 * time.Second, 6 * time.Second},
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				challengeRequest(http.StatusOK, "challenge_oob.json"),
				oobRequest(http.StatusBadRequest, "oob_pending.json"),
				oobRequest(http.StatusBadRequest, "oob_slow_down.json"),
				oobRequest(http.StatusBadRequest, "oob_pending.json"),
				oobRequest(http.StatusOK, "oob_success.json"),
			},
		},
		{
			testName: "Push MFA success without passcode",
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				challengeRequest(http.StatusOK, "challenge_oob.json"),
				oobRequest(http.StatusOK, "oob_success.json"),
			},
		},
		{
			testName: "Push MFA denied",
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				challengeRequest(http.StatusOK, "challenge_oob.json"),
				oobRequest(http.StatusBadRequest, "oob_denied.json"),
			},
			errIs: authApi.ErrPushFailed,
		},
		{
			testName: "Push MFA requires binding code",
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				challengeRequest(http.StatusOK, "challenge_prompt.json"),
			},
			errIs: authApi.ErrPushFailed,
		},
		{
			testName: "Push MFA unavailable",
			requests: []auth0Request{
				loginRequest(http.StatusForbidden, "mfa_required.json"),
				challengeRequest(http.StatusBadRequest, "challenge_error.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
	}
	commonAuth0Test(authTests, t)
}

func TestAuth0SetupFailsClosed(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)

	t.Run("Invalid URL", func(t *testing.T) {
		a := New()
		a.ApiConfig.Url = "http://"
		a.ApiConfig.AssertPin = pin
		assert.Error(t, a.Setup())
		assert.Nil(t, a.auth0Api)
	})

	t.Run("Invalid pinset", func(t *testing.T) {
		a := New()
		a.ApiConfig.Url = auth0Endpoint
		a.ApiConfig.AssertPin = []string{OAtest.TLSInvalidPinset}
		a.ProviderConfig = &ProviderApiConfig{
			ClientId:            clientID,
			ClientSecret:        clientSecret,
			MFAPushMaxRetries:   20,
			MFAPushDelaySeconds: 3,
		}
		assert.Error(t, a.Setup())
		assert.Nil(t, a.auth0Api)
	})
}
