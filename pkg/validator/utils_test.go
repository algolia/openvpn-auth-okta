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
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/keycloakAuthApi"
)

type testParse struct {
	testName         string
	provider         string
	otpLength        int
	password         string
	separator        string
	expectedPassword string
	expectedPasscode string
}

func TestParsePassword(t *testing.T) {
	tests := []testParse{
		{
			"TOTP - empty separator",
			"",
			0,
			"toto0123456",
			"",
			"toto0",
			"123456",
		},
		{
			"TOTP - non empty separator",
			"",
			0,
			"toto0|123456",
			"|",
			"toto0",
			"123456",
		},
		{
			"no TOTP - too short",
			"",
			0,
			"toto12345",
			"",
			"toto12345",
			"",
		},
		{
			"no TOTP - six digit password",
			"",
			0,
			"123456",
			"",
			"123456",
			"",
		},
		{
			"no TOTP - non empty separator",
			"",
			0,
			"toto12345",
			"|",
			"toto12345",
			"",
		},
		{
			"no TOTP - misplaced non empty separator",
			"",
			0,
			"tot|o123456",
			"|",
			"tot|o123456",
			"",
		},
		{
			"Keycloak TOTP - eight digits - empty separator",
			"Keycloak",
			8,
			"toto01234567",
			"",
			"toto",
			"01234567",
		},
		{
			"Keycloak TOTP - eight digits - non empty separator",
			"Keycloak",
			8,
			"toto0|12345678",
			"|",
			"toto0",
			"12345678",
		},
		{
			"Keycloak TOTP - six digits - empty separator",
			"Keycloak",
			6,
			"toto0123456",
			"",
			"toto0",
			"123456",
		},
		{
			"Keycloak no TOTP - six digits with eight digit policy",
			"Keycloak",
			8,
			"toto123456",
			"",
			"toto123456",
			"",
		},
		{
			"Keycloak no TOTP - eight digit password",
			"Keycloak",
			8,
			"12345678",
			"",
			"12345678",
			"",
		},
	}
	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			v := New()
			if test.provider == "Keycloak" {
				kc := keycloakAuthApi.New()
				kc.ApiConfig = v.api.GetApiConfig()
				kc.ApiConfig.Provider = "Keycloak"
				kc.ProviderConfig = &keycloakAuthApi.ProviderApiConfig{OTPLength: test.otpLength}
				v.api = kc
			}
			v.api.GetApiConfig().PasscodeSeparator = test.separator
			v.api.GetUserConfig().Password = test.password
			v.parsePassword()
			assert.Equal(t, test.expectedPassword, v.api.GetUserConfig().Password)
			assert.Equal(t, test.expectedPasscode, v.api.GetUserConfig().Passcode)
		})
	}
}

type usernameTest struct {
	testName string
	username string
	res      bool
}

type testControlFile struct {
	testName string
	path     string
	mode     fs.FileMode
	errMsg   string
}

func TestParsePinset(t *testing.T) {
	input := []byte("# comment\n  # indented comment\nabcdef\n\na#b\n")
	expected := []string{"abcdef", "a#b"}
	assert.Equal(t, expected, parsePinset(input))
}

func TestCheckUsernameFormat(t *testing.T) {
	tests := []usernameTest{
		{
			"Valid username - success",
			"dade.murphy@example.com",
			true,
		},
		{
			"Invalid username - failure",
			"dade.*murphy/",
			false,
		},
	}
	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			res := checkUsernameFormat(test.username)
			assert.Equal(t, test.res, res)
		})
	}
}

func TestCheckNotWritable(t *testing.T) {
	t.Run("File does not exist - false", func(t *testing.T) {
		res := checkNotWritable("MISSING")
		assert.False(t, res)
	})
}

func TestGetEnv(t *testing.T) {
	t.Run("Env var does not exist - falback", func(t *testing.T) {
		res := getEnv("THIS_ENV_VER_DOES_NOT_EXIST", "value")
		assert.Equal(t, res, "value")
	})
	t.Run("Env var is empty - falback", func(t *testing.T) {
		_ = os.Setenv("THIS_ENV_VAR_IS_EMPTY", "")
		res := getEnv("THIS_ENV_VAR_IS_EMPTY", "value")
		_ = os.Unsetenv("THIS_ENV_VAR_IS_EMPTY")
		assert.Equal(t, res, "value")
	})
}

func TestCheckControlFilePerm(t *testing.T) {
	tests := []testControlFile{
		{
			"Test empty control file path - failure",
			"",
			0600,
			"unknown control file",
		},
		{
			"Test valid control file permissions - success",
			"../../testing/fixtures/validator/valid_control_file",
			0600,
			"",
		},
		{
			"Test invalid control file permissions - success",
			"../../testing/fixtures/validator/invalid_control_file",
			0660,
			"control file writable by non-owners",
		},
		{
			"Test invalid control file dir permissions - success",
			"../../testing/fixtures/validator/invalid_ctrlfile_dir_perm/ctrl",
			0600,
			"control file dir writable by non-owners",
		},
	}
	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			v := New()
			if test.path != "" {
				v.controlFile = test.path
				_, _ = os.Create(test.path)
				defer func() { _ = os.Remove(test.path) }()
				// This is crapy but git does not group write bit ...
				if dirName := filepath.Base(filepath.Dir(test.path)); dirName == "invalid_ctrlfile_dir_perm" {
					_ = os.Chmod(filepath.Dir(test.path), 0770)
				}
				_ = os.Chmod(test.path, test.mode)
			}
			err := v.checkControlFilePerm()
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
