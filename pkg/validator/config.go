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
	"os"
	"strings"

	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/auth0AuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/cognitoAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/duoAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/keycloakAuthApi"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/oktaAuthApi"
	"gopkg.in/ini.v1"

	"github.com/phuslu/log"
)

var (
	cfgDefaultPaths = [7]string{
		"/etc/auth-validator/api.ini",
		"/etc/okta-auth-validator/api.ini",
		"/etc/openvpn/okta_openvpn.ini",
		"/etc/okta_openvpn.ini",
		"api.ini",
		"okta_openvpn.ini",
		"auth-validator.ini",
	}
	pinsetDefaultPaths = [6]string{
		"/etc/auth-validator/pinset.cfg",
		"/etc/okta-auth-validator/pinset.cfg",
		"/etc/openvpn/okta_pinset.cfg",
		"/etc/okta_pinset.cfg",
		"pinset.cfg",
		"okta_pinset.cfg",
	}
)

// Read the ini file containing the API config
func (validator *OpenVPNValidator) readConfigFile() error {
	log.Trace().Msg("validator.readConfigFile()")
	var cfgPaths []string
	if validator.configFile == "" {
		for _, v := range cfgDefaultPaths {
			cfgPaths = append(cfgPaths, v)
		}
	} else {
		cfgPaths = append(cfgPaths, validator.configFile)
	}

	for _, cfgFile := range cfgPaths {
		info, err := os.Stat(cfgFile)
		if err != nil {
			continue
		}

		if info.IsDir() {
			continue
		}

		// should never fail as err would be not nil only if cfgFile is not a string (or a []byte, a Reader)
		cfg, err := ini.Load(cfgFile)
		if err != nil {
			log.Error().Msgf("Error loading ini file \"%s\": %s",
				cfgFile,
				err)
			return err
		}

		log.DefaultLogger.Level = log.ParseLevel(
			cfg.Section("General").Key("LogLevel").In(
				log.DefaultLogger.Level.String(),
				[]string{"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR"}))

		apiConfig := &authApi.APIConfig{
			Provider:            "",
			AllowUntrustedUsers: false,
			MFARequired:         false,
			TOTPFallbackToPush:  false,
		}

		// Identify the MFA provider from the "General" section
		apiConfig.Provider = cfg.Section("General").Key("Provider").In(
			"",
			[]string{"Okta", "Duo", "Auth0", "Cognito", "Keycloak"})

		if apiConfig.Provider != "Duo" && apiConfig.Provider != "Okta" &&
			apiConfig.Provider != "Auth0" && apiConfig.Provider != "Cognito" &&
			apiConfig.Provider != "Keycloak" {
			log.Error().Msgf("Unsupported MFA provider %s in \"%s\"",
				apiConfig.Provider,
				cfgFile)
			return errors.New("unsupported MFA provider")
		}

		switch apiConfig.Provider {
		case "Okta":
			oktaApi := oktaAuthApi.New()
			oktaApi.ApiConfig = apiConfig
			validator.api = oktaApi

		case "Duo":
			duoApi := duoAuthApi.New()
			duoApi.ApiConfig = apiConfig
			validator.api = duoApi

		case "Auth0":
			auth0Api := auth0AuthApi.New()
			auth0Api.ApiConfig = apiConfig
			validator.api = auth0Api

		case "Cognito":
			cognitoApi := cognitoAuthApi.New()
			cognitoApi.ApiConfig = apiConfig
			validator.api = cognitoApi

		case "Keycloak":
			keycloakApi := keycloakAuthApi.New()
			keycloakApi.ApiConfig = apiConfig
			validator.api = keycloakApi
		}

		if err = validator.api.ParseConfig(cfg); err != nil {
			return err
		}

		if err := cfg.Section("General").StrictMapTo(apiConfig); err != nil {
			log.Error().Msgf("Error parsing ini file \"%s\": %s",
				cfgFile,
				err)
			return err
		}

		if apiConfig.Url == "" {
			log.Error().Msgf("Missing Url parameter in \"%s\"",
				cfgFile)
			return errors.New("missing param Url")
		}
		if len(apiConfig.PasscodeSeparator) > 1 {
			log.Error().Msgf("Invalid passcode separator in \"%s\", it should be empty or 1 character long",
				cfgFile)
			return errors.New("invalid passcode separator")
		}

		validator.configFile = cfgFile
		return nil
	}
	log.Error().Msgf("No ini file found in %v", cfgPaths)
	return errors.New("no ini file found")
}

// Read all allowed pubkey fingerprints for the API server from pinset file
func (validator *OpenVPNValidator) loadPinset() error {
	log.Trace().Msg("validator.loadPinset()")
	var pinsetPaths []string
	if validator.pinsetFile == "" {
		for _, v := range pinsetDefaultPaths {
			pinsetPaths = append(pinsetPaths, v)
		}
	} else {
		pinsetPaths = append(pinsetPaths, validator.pinsetFile)
	}

	for _, pinsetFile := range pinsetPaths {
		info, err := os.Stat(pinsetFile)
		if err != nil {
			continue
		}

		if info.IsDir() {
			continue
		}

		pinset, err := os.ReadFile(pinsetFile)
		if err != nil {
			log.Error().Msgf("Can not read pinset config file \"%s\": %s",
				pinsetFile,
				err)
			return err
		}

		validator.api.GetApiConfig().AssertPin = parsePinset(pinset)
		validator.pinsetFile = pinsetFile
		return nil
	}
	return errors.New("no pinset file found")
}

func parsePinset(content []byte) []string {
	var pins []string
	for line := range strings.SplitSeq(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pins = append(pins, line)
	}
	return pins
}
