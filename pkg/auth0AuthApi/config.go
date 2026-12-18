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
	"errors"

	"github.com/phuslu/log"
	"gopkg.in/ini.v1"
)

func (auth *Auth0AuthApi) ParseConfig(cfg *ini.File) error {
	auth.ProviderConfig = &ProviderApiConfig{
		ClientId:            "",
		ClientSecret:        "",
		MFAPushMaxRetries:   20,
		MFAPushDelaySeconds: 3,
	}
	if err := cfg.Section("Auth0API").StrictMapTo(auth.ProviderConfig); err != nil {
		log.Error().Msgf("Error parsing Auth0 section in ini file: %s", err)
		return err
	}
	if auth.ProviderConfig.ClientId == "" || auth.ProviderConfig.ClientSecret == "" {
		log.Error().Msg("Missing Auth0 ClientId or ClientSecret parameter")
		return errors.New("missing param ClientId or ClientSecret")
	}
	if auth.ProviderConfig.MFAPushDelaySeconds <= 0 {
		log.Error().Msg("Invalid MFAPushDelaySeconds, it should be greater than 0")
		return errors.New("invalid MFAPushDelaySeconds")
	}
	if auth.ProviderConfig.MFAPushMaxRetries <= 0 {
		log.Error().Msg("Invalid MFAPushMaxRetries, it should be greater than 0")
		return errors.New("invalid MFAPushMaxRetries")
	}
	return nil
}
