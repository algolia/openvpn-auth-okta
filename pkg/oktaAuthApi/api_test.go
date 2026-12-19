// SPDX-FileCopyrightText: 2023-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2023-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package oktaAuthApi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/h2non/gock.v1"
)

func TestOktaSetup(t *testing.T) {

	type poolTest struct {
		testName string
		host     string
		port     string
		pinset   []string
		errMsg   string
	}

	invalidHost := "invalid{host"
	invalidHostErr := fmt.Sprintf("parse \"https://%s:%s\": invalid character \"{\" in host name",
		invalidHost,
		testTLSPort)

	tests := []poolTest{
		{
			"Test valid pinset",
			OAtest.TLSHost,
			testTLSPort,
			[]string{OAtest.TLSValidPinset},
			"",
		},

		{
			"Test invalid pinset is verified on request, not setup",
			OAtest.TLSHost,
			testTLSPort,
			[]string{OAtest.TLSInvalidPinset},
			"",
		},

		{
			"Test unreachable host is not dialed during setup",
			OAtest.TLSHost,
			"1444",
			[]string{OAtest.TLSValidPinset},
			"",
		},

		{
			"Test invalid url",
			invalidHost,
			testTLSPort,
			[]string{},
			invalidHostErr,
		},
	}

	OAtest.StartTestHttpsServer(t, testTLSPort)

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			a := New()
			a.ApiConfig.Url = fmt.Sprintf("https://%s:%s", test.host, test.port)
			a.ApiConfig.AssertPin = test.pinset
			err := a.Setup()
			if test.errMsg == "" {
				assert.NoError(t, err)
			} else {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			}
		})
	}
}

func TestOktaReqSchemelessURL(t *testing.T) {
	defer gock.Off()
	OAtest.StartTestHttpsServer(t, testTLSPort)
	gock.Clean()
	gock.Flush()

	gock.New(oktaEndpoint).
		Post("/api/v1/authn").
		Reply(http.StatusOK).
		File("../../testing/fixtures/oktaApi/preauth_success_without_mfa.json")

	a := New()
	a.ApiConfig.Url = fmt.Sprintf("%s:%s", OAtest.TLSHost, testTLSPort)
	a.ApiConfig.AssertPin = pin
	a.UserConfig = &authApi.APIUserConfig{Username: username, Password: password}
	a.ProviderConfig = &ProviderApiConfig{Token: token}
	require.NoError(t, a.Setup())

	gock.InterceptClient(a.pool)
	gock.DisableNetworking()
	code, _, err := a.oktaReq(http.MethodPost, "/authn",
		map[string]string{"username": username, "password": password})
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, gock.IsDone())
}

func TestOktaReqInvalidURL(t *testing.T) {
	a := New()
	a.ApiConfig.Url = "invalid{host"
	a.UserConfig = &authApi.APIUserConfig{}
	a.ProviderConfig = &ProviderApiConfig{Token: token}
	code, body, err := a.oktaReq(http.MethodPost, "/authn", nil)
	if assert.Error(t, err) {
		assert.Equal(t, 0, code)
		assert.Nil(t, body)
	}
}

func TestOktaReq(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)

	type setupTest struct {
		testName string
		requests []authRequest
		errMsg   string
	}

	defer gock.Off()
	// Uncomment the following line to see HTTP requests intercepted by gock
	//gock.Observe(gock.DumpRequest)

	tests := []setupTest{
		{
			"invalid json response - failure",
			[]authRequest{
				{
					"/api/v1/authn",
					map[string]string{"username": username, "password": password},
					http.StatusInternalServerError,
					"invalid.json",
				},
			},
			"",
		},
		{
			"invalid payload - failure",
			[]authRequest{
				{
					"/api/v1/authn",
					nil,
					http.StatusInternalServerError,
					"invalid.json",
				},
			},
			"",
		},
	}

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			gock.Clean()
			gock.Flush()

			apiCfg := &authApi.APIConfig{
				Url:                 oktaEndpoint,
				UsernameSuffix:      "algolia.com",
				AssertPin:           pin,
				MFARequired:         false,
				AllowUntrustedUsers: true,
			}
			userCfg := &authApi.APIUserConfig{
				Username: username,
				Password: password,
				Passcode: "",
				ClientIp: ip,
			}
			providerCfg := &ProviderApiConfig{
				Token:               token,
				MFAPushMaxRetries:   20,
				MFAPushDelaySeconds: 3,
			}

			for _, req := range test.requests {
				reqponseFile := fmt.Sprintf("../../testing/fixtures/oktaApi/%s", req.jsonResponseFile)
				l := gock.New(oktaEndpoint)
				l = l.Post(req.path).
					MatchHeader("Authorization", fmt.Sprintf("SSWS %s", token)).
					MatchHeader("X-Forwarded-For", ip).
					MatchType("json").
					JSON(req.payload)
				l.Reply(req.httpStatus).
					File(reqponseFile)
			}

			a := New()
			assert.NotNil(t, a)
			a.ApiConfig = apiCfg
			a.UserConfig = userCfg
			a.ProviderConfig = providerCfg
			err := a.Setup()
			require.NoError(t, err)
			gock.InterceptClient(a.pool)
			// Lets ensure we wont reach the real okta API
			gock.DisableNetworking()
			_, _, err = a.oktaReq(http.MethodPost, test.requests[0].path, test.requests[0].payload)
			if test.errMsg == "" {
				assert.Nil(t, err)
			} else {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			}
		})
	}
}

func TestOktaReqRejectsOversizedResponse(t *testing.T) {
	defer gock.Off()
	gock.Clean()
	gock.Flush()

	gock.New(oktaEndpoint).
		Post("/api/v1/authn").
		Reply(http.StatusOK).
		BodyString(strings.Repeat("x", maxAPIResponseSize+1))

	a := New()
	a.ApiConfig.Url = oktaEndpoint
	a.ApiConfig.AssertPin = pin
	a.UserConfig = &authApi.APIUserConfig{Username: username, Password: password}
	a.ProviderConfig = &ProviderApiConfig{Token: token}
	require.NoError(t, a.Setup())

	gock.InterceptClient(a.pool)
	gock.DisableNetworking()
	code, body, err := a.oktaReq(http.MethodPost, "/authn",
		map[string]string{"username": username, "password": password})
	assert.Equal(t, 0, code)
	assert.Nil(t, body)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "exceeds maximum size")
	}
}
