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
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/ini.v1"
)

func TestParseConfig(t *testing.T) {
	tests := []struct {
		name              string
		file              string
		expectedOTPLength int
		errMsg            string
	}{
		{
			name:              "Parse valid Keycloak config with client secret and scope",
			file:              "../../testing/fixtures/validator/valid-keycloak.ini",
			expectedOTPLength: 6,
		},
		{
			name:              "Parse valid Keycloak public client config",
			file:              "../../testing/fixtures/validator/valid-keycloak-public.ini",
			expectedOTPLength: 6,
		},
		{
			name:              "Parse valid Keycloak config with eight digit OTP",
			file:              "../../testing/fixtures/validator/valid-keycloak-otp8.ini",
			expectedOTPLength: 8,
		},
		{
			name:   "Invalid Keycloak OTP length",
			file:   "../../testing/fixtures/validator/invalid_keycloak_otp_length.ini",
			errMsg: "invalid param OTPLength: must be 6 or 8",
		},
		{
			name:   "Missing client ID",
			file:   "../../testing/fixtures/validator/invalid_keycloak_credentials.ini",
			errMsg: "missing param ClientId",
		},
		{
			name:   "Missing realm",
			file:   "../../testing/fixtures/validator/invalid_keycloak_realm.ini",
			errMsg: "missing param Realm",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := ini.Load(test.file)
			assert.NoError(t, err)
			a := New()
			err = a.ParseConfig(cfg)
			if test.errMsg == "" {
				assert.NoError(t, err)
				assert.Equal(t, "client-id", a.ProviderConfig.ClientId)
				assert.Equal(t, "openvpn", a.ProviderConfig.Realm)
				assert.Equal(t, test.expectedOTPLength, a.GetOTPLength())
			} else if assert.Error(t, err) {
				assert.Contains(t, err.Error(), test.errMsg)
			}
		})
	}
}
