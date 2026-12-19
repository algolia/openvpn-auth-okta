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
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/ini.v1"
)

func TestParseConfig(t *testing.T) {
	tests := []struct {
		name    string
		content string
		errMsg  string
	}{
		{
			name: "Parse valid Cognito config with client secret",
			content: `
[CognitoAPI]
ClientId: client-id
ClientSecret: client-secret
Region: eu-west-1
`,
		},
		{
			name: "Parse valid Cognito config without client secret",
			content: `
[CognitoAPI]
ClientId: client-id
Region: us-east-1
`,
		},
		{
			name: "Missing client ID",
			content: `
[CognitoAPI]
Region: eu-west-1
`,
			errMsg: "missing param ClientId",
		},
		{
			name: "Missing region",
			content: `
[CognitoAPI]
ClientId: client-id
`,
			errMsg: "missing param Region",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := ini.Load([]byte(test.content))
			assert.NoError(t, err)
			a := New()
			err = a.ParseConfig(cfg)
			if test.errMsg == "" {
				assert.NoError(t, err)
				assert.Equal(t, "client-id", a.ProviderConfig.ClientId)
				assert.NotEmpty(t, a.ProviderConfig.Region)
			} else {
				if assert.Error(t, err) {
					assert.Contains(t, err.Error(), test.errMsg)
				}
			}
		})
	}
}
