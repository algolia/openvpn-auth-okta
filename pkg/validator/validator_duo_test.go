// SPDX-FileCopyrightText: 2025-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2025-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package validator

import (
	"fmt"
	"net/http"
	"testing"
	_ "unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/duoAuthApi"
	"gopkg.in/h2non/gock.v1"
)

//go:linkname getDuoPool gopkg.in/algolia/openvpn-auth-okta.v3/pkg/duoAuthApi.(*DuoAuthApi).getPool
func getDuoPool(*duoAuthApi.DuoAuthApi) *http.Client

type duoRequest struct {
	method           string
	path             string
	httpStatus       int
	jsonResponseFile string
}

type testDuoAuthenticate struct {
	testName    string
	userTrusted bool
	requests    []duoRequest
	ret         bool
	errMsg      string
}

func TestDuoAuthenticate(t *testing.T) {
	defer gock.Off()
	OAtest.StartTestHttpsServer(t, testTLSPort)

	tests := []testDuoAuthenticate{
		{
			"Untrusted user - false",
			false,
			nil,
			false,
			"user not trusted",
		},
		{
			"Valid user - true",
			true,
			[]duoRequest{
				{http.MethodGet, "/auth/v2/check", http.StatusOK, "check_success.json"},
				{http.MethodPost, "/auth/v2/preauth", http.StatusOK, "preauth_1_push_device.json"},
				{http.MethodPost, "/auth/v2/auth", http.StatusOK, "auth_allow.json"},
			},
			true,
			"",
		},
		{
			"Invalid user - false",
			true,
			[]duoRequest{
				{http.MethodGet, "/auth/v2/check", http.StatusOK, "check_success.json"},
				{http.MethodPost, "/auth/v2/preauth", http.StatusOK, "preauth_1_push_device.json"},
				{http.MethodPost, "/auth/v2/auth", http.StatusOK, "auth_deny.json"},
			},
			false,
			"authentication failed: push MFA failed",
		},
	}

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			gock.Clean()
			gock.CleanUnmatchedRequest()
			gock.Flush()

			for _, req := range test.requests {
				responseFile := fmt.Sprintf("../../testing/fixtures/duoApi/%s", req.jsonResponseFile)
				l := gock.New(duoEndpoint)
				if req.method == http.MethodGet {
					l = l.Get(req.path)
				} else {
					l = l.Post(req.path)
				}
				l.Reply(req.httpStatus).File(responseFile)
			}

			setEnv(setupEnv)
			v := New()
			v.configFile = "../../testing/fixtures/validator/valid-duo.ini"
			v.pinsetFile = "../../testing/fixtures/validator/valid-duo.cfg"
			ret := v.Setup(true, nil, nil)
			unsetEnv(setupEnv)
			require.True(t, ret)
			v.usernameTrusted = test.userTrusted
			gock.InterceptClient(getDuoPool(v.api.(*duoAuthApi.DuoAuthApi)))
			gock.DisableNetworking()
			err := v.Authenticate()
			assert.Equal(t, test.ret, v.isUserValid)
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

func TestDuoSetup(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)
	tests := []testSetup{
		{
			"Duo - Invalid url in config file / deferred - false",
			"../../testing/fixtures/validator/invalid_duo_url.ini",
			"../../testing/fixtures/validator/valid-duo.cfg",
			true,
			setupEnv,
			nil,
			false,
		},
		{
			"Duo - Valid config file / valid env / deferred - true",
			"../../testing/fixtures/validator/valid-duo.ini",
			"../../testing/fixtures/validator/valid-duo.cfg",
			true,
			setupEnv,
			nil,
			true,
		},
		{
			"Duo - Valid config file / valid env / via-env - true",
			"../../testing/fixtures/validator/valid-duo.ini",
			"../../testing/fixtures/validator/valid-duo.cfg",
			false,
			setupEnv,
			nil,
			true,
		},
		{
			"Duo - Valid config file / valid via-file / via-env - true",
			"../../testing/fixtures/validator/valid-duo.ini",
			"../../testing/fixtures/validator/valid-duo.cfg",
			false,
			nil,
			[]string{"../../testing/fixtures/validator/valid_viafile.cfg"},
			true,
		},
	}
	testSetups(tests, t)
}
