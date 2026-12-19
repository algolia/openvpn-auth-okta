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
	"errors"

	"github.com/phuslu/log"
	"gopkg.in/ini.v1"
)

func (auth *CognitoAuthApi) ParseConfig(cfg *ini.File) error {
	auth.ProviderConfig = &ProviderApiConfig{}
	if err := cfg.Section("CognitoAPI").StrictMapTo(auth.ProviderConfig); err != nil {
		log.Error().Msgf("Error parsing Cognito section in ini file: %s", err)
		return err
	}
	if auth.ProviderConfig.ClientId == "" {
		log.Error().Msg("Missing Cognito ClientId parameter")
		return errors.New("missing param ClientId")
	}
	if auth.ProviderConfig.Region == "" {
		log.Error().Msg("Missing Cognito Region parameter")
		return errors.New("missing param Region")
	}
	return nil
}
