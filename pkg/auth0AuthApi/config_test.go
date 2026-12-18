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
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/ini.v1"
)

func TestParseConfig(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		defaults bool
		errMsg   string
	}{
		{
			name: "Parse valid Auth0 config",
			content: `
[Auth0API]
ClientId: client-id
ClientSecret: client-secret
Realm: my-connection
Audience: https://api.example.com
Scope: openid profile
MFAPushMaxRetries: 5
MFAPushDelaySeconds: 2
`,
		},
		{
			name: "Parse valid Auth0 config with defaults",
			content: `
[Auth0API]
ClientId: client-id
ClientSecret: client-secret
`,
			defaults: true,
		},
		{
			name: "Missing client credentials",
			content: `
[Auth0API]
ClientId: client-id
`,
			errMsg: "missing param ClientId or ClientSecret",
		},
		{
			name: "Invalid push delay",
			content: `
[Auth0API]
ClientId: client-id
ClientSecret: client-secret
MFAPushDelaySeconds: 0
`,
			errMsg: "invalid MFAPushDelaySeconds",
		},
		{
			name: "Invalid push retries",
			content: `
[Auth0API]
ClientId: client-id
ClientSecret: client-secret
MFAPushMaxRetries: 0
`,
			errMsg: "invalid MFAPushMaxRetries",
		},
		{
			name: "Invalid Auth0 config type",
			content: `
[Auth0API]
ClientId: client-id
ClientSecret: client-secret
MFAPushMaxRetries: invalid
`,
			errMsg: "strconv.ParseInt",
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
				assert.Equal(t, "client-secret", a.ProviderConfig.ClientSecret)
				if test.defaults {
					assert.Equal(t, 20, a.ProviderConfig.MFAPushMaxRetries)
					assert.Equal(t, 3, a.ProviderConfig.MFAPushDelaySeconds)
				}
			} else {
				if assert.Error(t, err) {
					assert.Contains(t, err.Error(), test.errMsg)
				}
			}
		})
	}
}
