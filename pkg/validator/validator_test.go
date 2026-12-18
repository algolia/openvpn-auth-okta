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
	"testing"
	_ "unsafe"

	"github.com/stretchr/testify/assert"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
)

func TestWriteControlFile(t *testing.T) {
	tests := []testWriteFile{
		{
			"Test valid user - success",
			true,
			"1",
		},
		{
			"Test invalid user - success",
			false,
			"0",
		},
		{
			"Test non writable control file - success",
			false,
			"",
		},
	}
	var mode fs.FileMode
	for _, test := range tests {
		_, _ = os.Create(controlFile)
		defer func() { _ = os.Remove(controlFile) }()
		if test.expected == "" {
			mode = 0660
		} else {
			mode = 0600
		}
		_ = os.Chmod(controlFile, mode)
		t.Run(test.testName, func(t *testing.T) {
			v := New()
			v.controlFile = controlFile
			v.isUserValid = test.userValid
			v.WriteControlFile()
			ctrlValue, _ := os.ReadFile(controlFile)
			if test.expected == "" {
				i, _ := os.Stat(controlFile)
				size := i.Size()
				assert.Equal(t, size, int64(0))
			} else {
				assert.Equal(t, test.expected, string(ctrlValue))
			}
		})
	}
}

func testSetups(tests []testSetup, t *testing.T) {
	t.Helper()
	_, _ = os.Create(controlFile)
	defer func() { _ = os.Remove(controlFile) }()

	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			setEnv(test.env)
			v := New("INFO")
			v.configFile = test.cfgFile
			v.pinsetFile = test.pinsetFile
			ret := v.Setup(test.deferred, test.args, nil)
			unsetEnv(test.env)
			assert.Equal(t, test.ret, ret)
		})
	}
}

func TestSetupFailureWritesControlFile(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)
	_, _ = os.Create(controlFile)
	_ = os.Chmod(controlFile, 0600)
	defer func() { _ = os.Remove(controlFile) }()

	setEnv(setupEnv)
	defer unsetEnv(setupEnv)

	v := New("INFO")
	v.configFile = "../../testing/fixtures/validator/valid-okta.ini"
	v.pinsetFile = "../../testing/fixtures/validator/invalid_pinset.cfg"
	assert.False(t, v.Setup(true, nil, nil))

	ctrlValue, err := os.ReadFile(controlFile)
	assert.NoError(t, err)
	assert.Equal(t, "0", string(ctrlValue))
}

func TestSetupDeferredPluginEnvFailureWritesControlFile(t *testing.T) {
	_, _ = os.Create(controlFile)
	_ = os.Chmod(controlFile, 0600)
	defer func() { _ = os.Remove(controlFile) }()

	t.Setenv("auth_control_file", "")

	v := New("INFO")
	v.configFile = "../../testing/fixtures/validator/invalid.ini"
	v.pinsetFile = "../../testing/fixtures/validator/valid-okta.cfg"
	pluginEnv := &PluginEnv{
		ControlFile: controlFile,
		Username:    "dade.murphy",
		Password:    "test_password",
	}
	assert.False(t, v.Setup(true, nil, pluginEnv))

	ctrlValue, err := os.ReadFile(controlFile)
	assert.NoError(t, err)
	assert.Equal(t, "0", string(ctrlValue))
}
