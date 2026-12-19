// SPDX-FileCopyrightText: 2026-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2026-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/validator"
)

func TestPluginEnvJSONContract(t *testing.T) {
	original := pluginEnv{
		ControlFile: "/tmp/auth_control_file",
		ClientIp:    "192.0.2.1",
		CommonName:  "client.example.com",
		Username:    "user@example.com",
		Password:    "secret",
	}

	payload, err := json.Marshal(original)
	require.NoError(t, err)

	var decoded validator.PluginEnv
	require.NoError(t, json.Unmarshal(payload, &decoded))
	assert.Equal(t, validator.PluginEnv{
		ControlFile: original.ControlFile,
		ClientIp:    original.ClientIp,
		CommonName:  original.CommonName,
		Username:    original.Username,
		Password:    original.Password,
	}, decoded)
}
