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
	"errors"

	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/ini.v1"
)

func validOTPLength(length int) bool {
	return length == authApi.DefaultPasscodeLength || length == 8
}

func (auth *KeycloakAuthApi) ParseConfig(cfg *ini.File) error {
	auth.ProviderConfig = &ProviderApiConfig{
		OTPLength: authApi.DefaultPasscodeLength,
	}
	if err := cfg.Section("KeycloakAPI").StrictMapTo(auth.ProviderConfig); err != nil {
		log.Error().Msgf("Error parsing Keycloak section in ini file: %s", err)
		return err
	}
	if auth.ProviderConfig.ClientId == "" {
		log.Error().Msg("Missing Keycloak ClientId parameter")
		return errors.New("missing param ClientId")
	}
	if auth.ProviderConfig.Realm == "" {
		log.Error().Msg("Missing Keycloak Realm parameter")
		return errors.New("missing param Realm")
	}
	if !validOTPLength(auth.ProviderConfig.OTPLength) {
		log.Error().Msgf("Invalid Keycloak OTPLength %d: must be 6 or 8", auth.ProviderConfig.OTPLength)
		return errors.New("invalid param OTPLength: must be 6 or 8")
	}
	return nil
}
