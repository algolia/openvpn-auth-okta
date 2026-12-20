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
	"gopkg.in/ini.v1"
)

func (auth *KeycloakAuthApi) ParseConfig(cfg *ini.File) error {
	auth.ProviderConfig = &ProviderApiConfig{}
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
	return nil
}
