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
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/google/uuid"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/auth0AuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/cognitoAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/duoAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/keycloakAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/oktaAuthApi"
)

type OktaAuthApi = oktaAuthApi.OktaAuthApi
type DuoAuthApi = duoAuthApi.DuoAuthApi
type Auth0AuthApi = auth0AuthApi.Auth0AuthApi
type CognitoAuthApi = cognitoAuthApi.CognitoAuthApi
type KeycloakAuthApi = keycloakAuthApi.KeycloakAuthApi

type OpenVPNValidator struct {
	configFile      string
	pinsetFile      string
	usernameTrusted bool
	isUserValid     bool
	controlFile     string
	sessionId       string
	api             authApi.AuthApi
}

// Returns a validator:
// if no args is provided LogLevel will be INFO
// if a arg is provided and in ["TRACE","DEBUG","INFO","WARN","WARNING","ERROR"] use it as LogLevel
func New(args ...string) *OpenVPNValidator {
	api := oktaAuthApi.New()
	luuid := uuid.NewString()
	defaultLevel := "INFO"
	if len(args) > 0 {
		if slices.Contains([]string{"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR"}, args[0]) {
			defaultLevel = args[0]
		}
	}
	v := &OpenVPNValidator{
		usernameTrusted: false,
		isUserValid:     false,
		controlFile:     "",
		configFile:      "",
		sessionId:       luuid,
		api:             api,
	}
	v.initLogFormatter(log.ParseLevel(defaultLevel))
	return v
}

// Setup the validator depending on the way it's invoked
func (validator *OpenVPNValidator) Setup(deferred bool, args []string, pluginEnv *PluginEnv) bool {
	log.Trace().Msg("validator.Setup()")
	if deferred && pluginEnv != nil {
		validator.controlFile = pluginEnv.ControlFile
	}
	if err := validator.readConfigFile(); err != nil {
		log.Error().Msg("ReadConfigFile failure")
		if deferred {
			/*
			 * if invoked as a deferred plugin, we should always exit 0 and write result
			 * in the control file.
			 * here the validator control may not have been yet set, force it
			 */
			if validator.controlFile == "" {
				validator.controlFile = os.Getenv("auth_control_file")
			}
			validator.WriteControlFile()
		}
		return false
	}

	if !deferred {
		// We're running in "Script Plugins" mode with "via-env" method
		// see "--auth-user-pass-verify cmd method" in
		//   https://openvpn.net/community-resources/reference-manual-for-openvpn-2-4/
		if len(args) > 0 {
			// via-file" method
			if err := validator.loadViaFile(args[0]); err != nil {
				log.Error().Msg("LoadViaFile failure")
				return false
			}
		} else {
			// "via-env" method
			if err := validator.loadEnvVars(nil); err != nil {
				log.Error().Msg("LoadEnvVars failure")
				return false
			}
		}
	} else {
		// We're running in "Shared Object Plugin" mode
		// see https://openvpn.net/community-resources/using-alternative-authentication-methods/
		if err := validator.loadEnvVars(pluginEnv); err != nil {
			log.Error().Msg("LoadEnvVars (deferred) failure")
			validator.WriteControlFile()
			return false
		}
	}

	if err := validator.loadPinset(); err != nil {
		log.Error().Msg("LoadPinset failure")
		if deferred {
			validator.WriteControlFile()
		}
		return false
	}
	validator.parsePassword()
	if err := validator.api.Setup(); err != nil {
		log.Error().Msgf("%s Setup failure: %s", validator.api.GetApiConfig().Provider, err)
		if deferred {
			validator.WriteControlFile()
		}
		return false
	}
	validator.setLogUser()
	return true
}

// Authenticate the user against Okta API
func (validator *OpenVPNValidator) Authenticate() error {
	log.Trace().Msg("validator.Authenticate()")
	if !validator.usernameTrusted {
		log.Warn().Msgf("is not trusted - failing")
		return errors.New("user not trusted")
	}

	if err := validator.api.Auth(); err != nil {
		log.Warn().Msgf("Authentication failed: %s", err)
		return fmt.Errorf("authentication failed: %w", err)
	}

	validator.isUserValid = true
	return nil
}

// Write the authentication result in the OpenVPN control file (only used in deferred mode)
func (validator *OpenVPNValidator) WriteControlFile() {
	log.Trace().Msg("validator.WriteControlFile()")
	if err := validator.checkControlFilePerm(); err != nil {
		return
	}

	valToWrite := []byte("0")
	if validator.isUserValid {
		valToWrite = []byte("1")
	}
	if err := os.WriteFile(validator.controlFile, valToWrite, 0600); err != nil {
		log.Error().Msgf("Failed to write to OpenVPN control file \"%s\": %s",
			validator.controlFile,
			err)
	}
}
