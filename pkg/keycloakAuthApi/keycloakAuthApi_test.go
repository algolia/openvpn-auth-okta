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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/h2non/gock.v1"
)

var pin = []string{OAtest.TLSValidPinset}

const (
	testTLSPort  = "2450"
	keycloakHost = "https://" + OAtest.TLSHost + ":" + testTLSPort
	realm        = "openvpn"
	tokenPath    = "/realms/" + realm + "/protocol/openid-connect/token"
	clientID     = "client-id"
	clientSecret = "client-secret"
	username     = "dade.murphy@example.com"
	password     = "test_password"
	passcode     = "987654"
	ip           = "1.2.3.4"
)

type keycloakRequest struct {
	form         map[string]string
	headers      map[string]string
	httpStatus   int
	responseFile string
}

type keycloakTest struct {
	testName       string
	mfaRequired    bool
	passcode       string
	scope          string
	noClientSecret bool
	requests       []keycloakRequest
	errMsg         string
	errContains    string
	errIs          error
}

func formBody(form map[string]string) string {
	vals := url.Values{}
	for k, v := range form {
		vals.Set(k, v)
	}
	return "^" + regexp.QuoteMeta(vals.Encode()) + "$"
}

func mockKeycloakRequest(req keycloakRequest) {
	l := gock.New(keycloakHost).
		Post(tokenPath).
		MatchType("application/x-www-form-urlencoded").
		BodyString(formBody(req.form))
	for k, v := range req.headers {
		l = l.MatchHeader(k, v)
	}
	l.Reply(req.httpStatus).File(fmt.Sprintf("../../testing/fixtures/keycloakApi/%s", req.responseFile))
}

func keycloakForm(overrides map[string]string, omit map[string]bool) map[string]string {
	form := map[string]string{
		"grant_type":    "password",
		"client_id":     clientID,
		"client_secret": clientSecret,
		"username":      username,
		"password":      password,
	}
	for k := range omit {
		delete(form, k)
	}
	maps.Copy(form, overrides)
	return form
}

func keycloakRequestFor(form map[string]string, status int, file string) keycloakRequest {
	return keycloakRequest{
		form:         form,
		headers:      map[string]string{"X-Forwarded-For": ip},
		httpStatus:   status,
		responseFile: file,
	}
}

func commonKeycloakTest(authTests []keycloakTest, t *testing.T) {
	defer gock.Off()
	OAtest.StartTestHttpsServer(t, testTLSPort)
	for _, test := range authTests {
		t.Run(test.testName, func(t *testing.T) {
			gock.Clean()
			gock.CleanUnmatchedRequest()
			gock.Flush()

			apiCfg := &authApi.APIConfig{
				Url:                 keycloakHost,
				UsernameSuffix:      "example.com",
				AssertPin:           pin,
				MFARequired:         test.mfaRequired,
				AllowUntrustedUsers: true,
			}
			userCfg := &authApi.APIUserConfig{
				Username: username,
				Password: password,
				Passcode: test.passcode,
				ClientIp: ip,
			}
			providerCfg := &ProviderApiConfig{
				ClientId: clientID,
				Realm:    realm,
				Scope:    test.scope,
			}
			if !test.noClientSecret {
				providerCfg.ClientSecret = clientSecret
			}

			pool, err := apiCfg.ApiInitPool()
			require.NoError(t, err)
			gock.InterceptClient(pool)

			for _, req := range test.requests {
				mockKeycloakRequest(req)
			}

			a := &KeycloakAuthApi{
				ApiConfig:      apiCfg,
				UserConfig:     userCfg,
				ProviderConfig: providerCfg,
				pool:           pool,
			}
			require.NoError(t, a.Setup())
			assert.Same(t, pool, a.getPool())
			assert.NotNil(t, a.getPool().CheckRedirect)

			gock.DisableNetworking()
			err = a.Auth()
			if test.errMsg != "" {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			} else if test.errContains != "" {
				if assert.Error(t, err) {
					assert.ErrorContains(t, err, test.errContains)
				}
			} else if test.errIs != nil {
				assert.ErrorIs(t, err, test.errIs)
			} else {
				assert.NoError(t, err)
			}
			assert.False(t, gock.HasUnmatchedRequest(), "Gock has unmatched requests")
			assert.False(t, gock.IsPending(), "Pending Gock requests")
			assert.True(t, gock.IsDone(), "Gock is not done")
		})
	}
}

func TestKeycloakAuthLogin(t *testing.T) {
	authTests := []keycloakTest{
		{
			testName: "Login success with client secret",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusOK, "token_success.json"),
			},
		},
		{
			testName:       "Login success with public client",
			noClientSecret: true,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, map[string]bool{"client_secret": true}), http.StatusOK, "token_success.json"),
			},
		},
		{
			testName: "Login success with scope and TOTP passcode",
			passcode: passcode,
			scope:    "openid profile email",
			requests: []keycloakRequest{
				keycloakRequestFor(
					keycloakForm(map[string]string{
						"scope": "openid profile email",
						"otp":   passcode,
					}, nil),
					http.StatusOK,
					"token_success.json",
				),
			},
		},
		{
			testName:    "Login without MFA is rejected when MFA required",
			mfaRequired: true,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusOK, "token_success.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName:    "Login success with TOTP when MFA required",
			mfaRequired: true,
			passcode:    passcode,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(map[string]string{"otp": passcode}, nil), http.StatusOK, "token_mfa_success.json"),
			},
		},
		{
			testName:    "Login success with TOTP AMR in ID token when MFA required",
			mfaRequired: true,
			passcode:    passcode,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(map[string]string{"otp": passcode}, nil), http.StatusOK, "token_mfa_id_token.json"),
			},
		},
		{
			testName:    "MFA required TOTP without AMR proof is rejected",
			mfaRequired: true,
			passcode:    passcode,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(map[string]string{"otp": passcode}, nil), http.StatusOK, "token_success.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName:    "MFA required TOTP with AMR lacking otp is rejected",
			mfaRequired: true,
			passcode:    passcode,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(map[string]string{"otp": passcode}, nil), http.StatusOK, "token_mfa_no_otp.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName: "Invalid credentials",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusUnauthorized, "invalid_credentials.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Invalid credentials with passcode stays generic",
			passcode: passcode,
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(map[string]string{"otp": passcode}, nil), http.StatusBadRequest, "invalid_credentials.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Account is not fully set up stays generic",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "account_not_fully_set_up.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Account disabled stays generic",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "account_disabled.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Invalid grant with custom description stays generic",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "invalid_grant_custom.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Invalid client",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusUnauthorized, "invalid_client.json"),
			},
			errMsg: "keycloak authentication failed: invalid client credentials",
		},
		{
			testName: "Unauthorized client",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "unauthorized_client.json"),
			},
			errMsg: "keycloak authentication failed: client not allowed for direct access grants",
		},
		{
			testName: "Unsupported grant type",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "unsupported_grant_type.json"),
			},
			errMsg: "keycloak authentication failed: unsupported_grant_type: Unsupported grant_type",
		},
		{
			testName: "Error without description",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadRequest, "invalid_request_no_description.json"),
			},
			errMsg: "keycloak authentication failed: invalid_request",
		},
		{
			testName: "Non-JSON error response is not echoed",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusBadGateway, "error_page.html"),
			},
			errMsg: "keycloak authentication failed: unexpected HTTP status 502",
		},
		{
			testName: "OAuth error with HTTP 200",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusOK, "invalid_credentials.json"),
			},
			errMsg: "keycloak authentication failed: invalid credentials",
		},
		{
			testName: "Response without token is rejected",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusOK, "empty_token.json"),
			},
			errMsg: "keycloak authentication returned no token",
		},
		{
			testName: "Malformed success response is rejected",
			requests: []keycloakRequest{
				keycloakRequestFor(keycloakForm(nil, nil), http.StatusOK, "invalid_json.json"),
			},
			errContains: "keycloak authentication failed: invalid response:",
		},
	}
	commonKeycloakTest(authTests, t)
}

func TestKeycloakTokenURL(t *testing.T) {
	tests := []struct {
		name     string
		rawURL   string
		realm    string
		expected string
		errMsg   string
	}{
		{
			name:     "Base URL",
			rawURL:   "https://keycloak.example.com",
			realm:    "openvpn",
			expected: "https://keycloak.example.com/realms/openvpn/protocol/openid-connect/token",
		},
		{
			name:     "Trailing slash and scheme-less URL",
			rawURL:   "keycloak.example.com/",
			realm:    "openvpn",
			expected: "https://keycloak.example.com/realms/openvpn/protocol/openid-connect/token",
		},
		{
			name:     "Path prefix",
			rawURL:   "https://keycloak.example.com/auth/",
			realm:    "openvpn",
			expected: "https://keycloak.example.com/auth/realms/openvpn/protocol/openid-connect/token",
		},
		{
			name:   "HTTP URL rejected",
			rawURL: "http://keycloak.example.com",
			realm:  "openvpn",
			errMsg: "must be https",
		},
		{
			name:   "Invalid URL rejected",
			rawURL: "http://",
			realm:  "openvpn",
			errMsg: "invalid auth API URL",
		},
		{
			name:   "Query rejected",
			rawURL: "https://keycloak.example.com?foo=bar",
			realm:  "openvpn",
			errMsg: "must not contain query, fragment or user info",
		},
		{
			name:   "Fragment rejected",
			rawURL: "https://keycloak.example.com#fragment",
			realm:  "openvpn",
			errMsg: "must not contain query, fragment or user info",
		},
		{
			name:   "User info rejected",
			rawURL: "https://user@keycloak.example.com",
			realm:  "openvpn",
			errMsg: "must not contain query, fragment or user info",
		},
		{
			name:   "Empty query rejected",
			rawURL: "https://keycloak.example.com?",
			realm:  "openvpn",
			errMsg: "must not contain query, fragment or user info",
		},
		{
			name:   "URL path dot segment rejected",
			rawURL: "https://keycloak.example.com/auth/../evil",
			realm:  "openvpn",
			errMsg: "path must not contain dot segments",
		},
		{
			name:   "URL path percent encoding rejected",
			rawURL: "https://keycloak.example.com/auth%2Fevil",
			realm:  "openvpn",
			errMsg: "path must not contain percent-encoded characters",
		},
		{
			name:   "Missing realm rejected",
			rawURL: "https://keycloak.example.com",
			realm:  "",
			errMsg: "missing param Realm",
		},
		{
			name:   "Realm with path separator rejected",
			rawURL: "https://keycloak.example.com",
			realm:  "openvpn/realm",
			errMsg: "invalid keycloak realm",
		},
		{
			name:   "Realm dot rejected",
			rawURL: "https://keycloak.example.com",
			realm:  ".",
			errMsg: "invalid keycloak realm",
		},
		{
			name:   "Realm dot dot rejected",
			rawURL: "https://keycloak.example.com",
			realm:  "..",
			errMsg: "invalid keycloak realm",
		},
		{
			name:   "Realm percent encoding rejected",
			rawURL: "https://keycloak.example.com",
			realm:  "open%76pn",
			errMsg: "invalid keycloak realm",
		},
		{
			name:   "Realm backslash rejected",
			rawURL: "https://keycloak.example.com",
			realm:  "open\\vpn",
			errMsg: "invalid keycloak realm",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := keycloakTokenURL(test.rawURL, test.realm)
			if test.errMsg != "" {
				if assert.Error(t, err) {
					assert.Contains(t, err.Error(), test.errMsg)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.expected, got)
		})
	}
}

func TestKeycloakSetupFailsClosed(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)

	tests := []struct {
		name         string
		url          string
		providerCfg  *ProviderApiConfig
		wantErr      string
		wantTokenURL string
	}{
		{
			name:        "Missing provider config",
			url:         keycloakHost,
			providerCfg: nil,
			wantErr:     "missing param ClientId",
		},
		{
			name:        "Missing client ID",
			url:         keycloakHost,
			providerCfg: &ProviderApiConfig{Realm: realm},
			wantErr:     "missing param ClientId",
		},
		{
			name:        "Missing realm",
			url:         keycloakHost,
			providerCfg: &ProviderApiConfig{ClientId: clientID},
			wantErr:     "missing param Realm",
		},
		{
			name:        "Invalid OTP length",
			url:         keycloakHost,
			providerCfg: &ProviderApiConfig{ClientId: clientID, Realm: realm, OTPLength: 7},
			wantErr:     "invalid param OTPLength: must be 6 or 8",
		},
		{
			name:        "HTTP URL rejected",
			url:         "http://127.0.0.1:" + testTLSPort,
			providerCfg: &ProviderApiConfig{ClientId: clientID, Realm: realm},
			wantErr:     "must be https",
		},
		{
			name:        "URL with query rejected",
			url:         keycloakHost + "?foo=bar",
			providerCfg: &ProviderApiConfig{ClientId: clientID, Realm: realm},
			wantErr:     "must not contain query, fragment or user info",
		},
		{
			name:         "Valid setup",
			url:          keycloakHost + "/auth/",
			providerCfg:  &ProviderApiConfig{ClientId: clientID, Realm: realm},
			wantTokenURL: keycloakHost + "/auth" + tokenPath,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a := New()
			a.ApiConfig.Url = test.url
			a.ApiConfig.AssertPin = pin
			a.ProviderConfig = test.providerCfg
			err := a.Setup()
			if test.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), test.wantErr)
				assert.Nil(t, a.getPool())
				assert.Empty(t, a.tokenURL)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, a.getPool())
			assert.Equal(t, test.wantTokenURL, a.tokenURL)
			assert.Error(t, a.getPool().CheckRedirect(nil, nil))
		})
	}
}

func TestKeycloakAccessors(t *testing.T) {
	a := New()
	assert.Same(t, a.ApiConfig, a.GetApiConfig())
	assert.Same(t, a.UserConfig, a.GetUserConfig())
	assert.Equal(t, "Keycloak", a.GetApiConfig().Provider)
	assert.False(t, a.GetApiConfig().AllowUntrustedUsers)
	assert.False(t, a.GetApiConfig().MFARequired)
	assert.False(t, a.GetApiConfig().TOTPFallbackToPush)
	assert.Equal(t, authApi.DefaultPasscodeLength, a.GetOTPLength())
	a.ProviderConfig = &ProviderApiConfig{OTPLength: 8}
	assert.Equal(t, 8, a.GetOTPLength())
}

func TestKeycloakTokenOTPProof(t *testing.T) {
	header := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
	payload := func(body string) string {
		return header + "." + base64.RawURLEncoding.EncodeToString([]byte(body)) + ".sig"
	}
	assert.True(t, jwtHasAMRValue(payload(`{"amr":["pwd","otp"]}`), "otp"))
	assert.True(t, jwtHasAMRValue(payload(`{"amr":"otp"}`), "otp"))
	assert.False(t, jwtHasAMRValue(payload(`{"amr":["OTP"]}`), "otp"))
	assert.False(t, jwtHasAMRValue(payload(`{"amr":[" otp "]}`), "otp"))
	assert.False(t, jwtHasAMRValue(payload(`{"amr":["pwd"]}`), "otp"))
	assert.False(t, jwtHasAMRValue(payload(`{"amr":null}`), "otp"))
	assert.False(t, jwtHasAMRValue(payload(`not-json`), "otp"))
	assert.False(t, jwtHasAMRValue("opaque-token", "otp"))
	assert.False(t, jwtHasAMRValue("a.b", "otp"))
	assert.False(t, jwtHasAMRValue("a.!.c", "otp"))

	assert.True(t, tokenHasOTPProof(keycloakTokenResponse{
		AccessToken: "opaque",
		IDToken:     payload(`{"amr":["otp"]}`),
	}))
	assert.True(t, tokenHasOTPProof(keycloakTokenResponse{
		AccessToken: payload(`{"amr":["otp"]}`),
		IDToken:     "opaque",
	}))
	assert.False(t, tokenHasOTPProof(keycloakTokenResponse{
		AccessToken: payload(`{"amr":["pwd"]}`),
		IDToken:     payload(`{"amr":["pwd"]}`),
	}))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newKeycloakAuthForRoundTrip(transport http.RoundTripper) *KeycloakAuthApi {
	return &KeycloakAuthApi{
		ApiConfig: &authApi.APIConfig{},
		UserConfig: &authApi.APIUserConfig{
			Username: username,
			Password: password,
		},
		ProviderConfig: &ProviderApiConfig{
			ClientId: clientID,
			Realm:    realm,
		},
		pool:     &http.Client{Transport: transport},
		tokenURL: keycloakHost + tokenPath,
	}
}

func TestKeycloakAuthClientErrors(t *testing.T) {
	t.Run("Transport error is wrapped", func(t *testing.T) {
		cause := errors.New("network down")
		a := newKeycloakAuthForRoundTrip(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, cause
		}))
		err := a.Auth()
		assert.ErrorIs(t, err, cause)
		assert.ErrorContains(t, err, "keycloak authentication failed: Post ")
		assert.ErrorContains(t, err, "network down")
	})

	t.Run("Response read error is wrapped", func(t *testing.T) {
		cause := errors.New("read failed")
		a := newKeycloakAuthForRoundTrip(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(errReader{err: cause}),
			}, nil
		}))
		err := a.Auth()
		assert.ErrorIs(t, err, cause)
		assert.EqualError(t, err, "keycloak authentication response read failed: read failed")
	})

	t.Run("Oversized response is rejected", func(t *testing.T) {
		a := newKeycloakAuthForRoundTrip(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(strings.Repeat("a", maxKeycloakResponseBytes+1))),
			}, nil
		}))
		assert.EqualError(t, a.Auth(), "keycloak authentication response is too large")
	})

	t.Run("Request creation error is wrapped", func(t *testing.T) {
		a := newKeycloakAuthForRoundTrip(roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("request should not be sent")
			return nil, nil
		}))
		a.tokenURL = "://invalid"
		assert.ErrorContains(t, a.Auth(), "keycloak authentication request failed:")
	})

	t.Run("Uninitialized client rejected", func(t *testing.T) {
		a := New()
		a.ProviderConfig = &ProviderApiConfig{ClientId: clientID, Realm: realm}
		assert.EqualError(t, a.Auth(), "keycloak authentication client is not initialized")
	})

	t.Run("Missing provider config rejected", func(t *testing.T) {
		a := New()
		a.ProviderConfig = nil
		assert.EqualError(t, a.Auth(), "missing param ClientId")
	})

	t.Run("Missing user config rejected", func(t *testing.T) {
		a := newKeycloakAuthForRoundTrip(roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("request should not be sent")
			return nil, nil
		}))
		a.UserConfig = nil
		assert.EqualError(t, a.Auth(), "missing user config")
	})
}

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestMapKeycloakError(t *testing.T) {
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{}),
		"keycloak authentication failed: unexpected HTTP status 400")
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{
		Error:            "invalid_grant",
		ErrorDescription: "Invalid user credentials",
	}), "keycloak authentication failed: invalid credentials")
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{
		Error:            "invalid_grant",
		ErrorDescription: "Account disabled",
	}), "keycloak authentication failed: invalid credentials")
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{
		Error:            "invalid_grant",
		ErrorDescription: "Token is not active",
	}), "keycloak authentication failed: invalid credentials")
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{
		Error: "invalid_request",
	}), "keycloak authentication failed: invalid_request")
	assert.EqualError(t, mapKeycloakError(http.StatusBadRequest, keycloakTokenResponse{
		Error:            "invalid_request",
		ErrorDescription: "Missing parameter",
	}), "keycloak authentication failed: invalid_request: Missing parameter")
}
