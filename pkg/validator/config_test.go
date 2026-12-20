// SPDX-FileCopyrightText: 2023-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2023-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package validator

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/cognitoAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/keycloakAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/oktaAuthApi"
)

// used in TestReadConfigFile, TestLoadPinset
type testCfgFile struct {
	testName string
	path     string
	link     string
	errMsg   string
}

func TestReadConfigFile(t *testing.T) {
	tests := []testCfgFile{
		{
			"Valid config file - success",
			"../../testing/fixtures/validator/valid-okta.ini",
			"",
			"",
		},
		{
			"Valid Auth0 config file - success",
			"../../testing/fixtures/validator/valid-auth0.ini",
			"",
			"",
		},
		{
			"Valid Cognito config file - success",
			"../../testing/fixtures/validator/valid-cognito.ini",
			"",
			"",
		},
		{
			"Valid Keycloak config file - success",
			"../../testing/fixtures/validator/valid-keycloak.ini",
			"",
			"",
		},
		{
			"Valid config file link - success",
			"",
			"../../testing/fixtures/validator/valid-okta.ini",
			"",
		},
		{
			"Invalid config file - failure",
			"../../testing/fixtures/validator/invalid.ini",
			"",
			"unsupported MFA provider",
		},
		{
			"Invalid config file - missing url - failure",
			"../../testing/fixtures/validator/invalid4.ini",
			"",
			"missing param Url",
		},
		{
			"Invalid config file - missing Okta token - failure",
			"../../testing/fixtures/validator/invalid5.ini",
			"",
			"missing param Okta Token",
		},
		{
			"Invalid config file - invalid general config type - failure",
			"../../testing/fixtures/validator/invalid6.ini",
			"",
			"set field \"MFARequired\": parsing \"aaaaa\": invalid syntax",
		},
		{
			"Invalid config file - invalid Okta config type - failure",
			"../../testing/fixtures/validator/invalid7.ini",
			"",
			"set field \"MFAPushDelaySeconds\": strconv.ParseInt: parsing \"toto\": invalid syntax",
		},
		{
			"Invalid config file - invalid push delay - failure",
			"../../testing/fixtures/validator/invalid_okta_push_delay.ini",
			"",
			"invalid MFAPushDelaySeconds",
		},
		{
			"Invalid config file - invalid push max retries - failure",
			"../../testing/fixtures/validator/invalid_okta_push_max_retries.ini",
			"",
			"invalid MFAPushMaxRetries",
		},
		{
			"Invalid config file - invalid Duo config type - failure",
			"../../testing/fixtures/validator/invalid8.ini",
			"",
			"set field \"Timeout\": strconv.ParseInt: parsing \"aaaa\": invalid syntax",
		},
		{
			"Invalid config file - missing Duo param - failure",
			"../../testing/fixtures/validator/invalid9.ini",
			"",
			"missing param iKey or sKey",
		},
		{
			"Invalid config file - missing Auth0 param - failure",
			"../../testing/fixtures/validator/invalid_auth0_credentials.ini",
			"",
			"missing param ClientId or ClientSecret",
		},
		{
			"Invalid config file - invalid Auth0 push delay - failure",
			"../../testing/fixtures/validator/invalid_auth0_push_delay.ini",
			"",
			"invalid MFAPushDelaySeconds",
		},
		{
			"Invalid config file - missing Cognito param - failure",
			"../../testing/fixtures/validator/invalid_cognito_credentials.ini",
			"",
			"missing param ClientId",
		},
		{
			"Invalid config file - missing Cognito region - failure",
			"../../testing/fixtures/validator/invalid_cognito_region.ini",
			"",
			"missing param Region",
		},
		{
			"Invalid config file - missing Keycloak credentials - failure",
			"../../testing/fixtures/validator/invalid_keycloak_credentials.ini",
			"",
			"missing param ClientId",
		},
		{
			"Invalid config file - missing Keycloak realm - failure",
			"../../testing/fixtures/validator/invalid_keycloak_realm.ini",
			"",
			"missing param Realm",
		},
		{
			"Invalid config file - missing delimiter - failure",
			"../../testing/fixtures/validator/invalid2.ini",
			"",
			"key-value delimiter not found: UsernameSuffix\n",
		},
		{
			"Invalid config file - invalid provider - failure",
			"../../testing/fixtures/validator/invalid3.ini",
			"",
			"unsupported MFA provider",
		},
		{
			"Invalid config file - invalid passcode separator - failure",
			"../../testing/fixtures/validator/invalid_separator.ini",
			"",
			"invalid passcode separator",
		},
		{
			"Missing config file - failure",
			"MISSING",
			"",
			"no ini file found",
		},
		{
			"Config file is a dir - failure",
			"../../testing/fixtures/validator/",
			"",
			"no ini file found",
		},
	}

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			v := New()
			v.configFile = test.path
			if test.path == "" {
				_ = os.Symlink(test.link, "api.ini")
			}
			err := v.readConfigFile()
			if test.path == "" {
				_ = os.Remove("api.ini")
			}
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

func TestReadConfigFileSelectsCognitoProvider(t *testing.T) {
	v := New()
	v.configFile = "../../testing/fixtures/validator/valid-cognito.ini"
	assert.NoError(t, v.readConfigFile())
	assert.IsType(t, &cognitoAuthApi.CognitoAuthApi{}, v.api)
}

func TestReadConfigFileSelectsKeycloakProvider(t *testing.T) {
	v := New()
	v.configFile = "../../testing/fixtures/validator/valid-keycloak.ini"
	assert.NoError(t, v.readConfigFile())
	assert.IsType(t, &keycloakAuthApi.KeycloakAuthApi{}, v.api)
}

func TestLoadPinset(t *testing.T) {
	tests := []testCfgFile{
		{
			"Valid pinset file - success",
			"../../testing/fixtures/validator/valid-okta.cfg",
			"",
			"",
		},
		{
			"Valid pinset with whitespace - success",
			"../../testing/fixtures/validator/valid_whitespace_pinset.cfg",
			"",
			"",
		},
		{
			"Valid pinset link - success",
			"",
			"../../testing/fixtures/validator/valid-okta.cfg",
			"",
		},
		{
			"Missing pinset file - failure",
			"MISSING",
			"",
			"no pinset file found",
		},
		{
			"Pinset file is a dir - failure",
			"../../testing/fixtures/validator/",
			"",
			"no pinset file found",
		},
	}

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			v := New()
			v.api = oktaAuthApi.New()
			v.pinsetFile = test.path
			if test.path == "" {
				_ = os.Symlink(test.link, "pinset.cfg")
			}
			err := v.loadPinset()
			if test.path == "" {
				_ = os.Remove("pinset.cfg")
			}
			if test.errMsg == "" {
				assert.NoError(t, err)
				assert.True(t, slices.Contains(v.api.GetApiConfig().AssertPin, pin))
			} else {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			}
		})
	}
}
