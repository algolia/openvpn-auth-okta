// SPDX-FileCopyrightText: 2023-Present Algolia
//
// SPDX-License-Identifier: MPL-2.0
//
// Copyright 2023-Present Algolia
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package oktaAuthApi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

const maxAPIResponseSize = 1 << 20

var responseValidator = sync.OnceValue(func() *validator.Validate {
	return validator.New(validator.WithRequiredStructEnabled())
})

func (auth *OktaAuthApi) Setup() (err error) {
	auth.pool, err = auth.ApiConfig.ApiInitPool()
	if err != nil {
		return err
	}
	if err = auth.initRequestState(); err != nil {
		return err
	}
	if auth.allowedGroups == nil && auth.ProviderConfig != nil && auth.ProviderConfig.AllowedGroups != "" {
		auth.allowedGroups = parseAllowedGroups(auth.ProviderConfig.AllowedGroups)
	}
	return nil
}

func (auth *OktaAuthApi) initRequestState() error {
	u, err := url.ParseRequestURI(authApi.NormalizeURL(auth.ApiConfig.Url))
	if err != nil {
		log.Error().Msgf("Error parsing Okta API URL: %s", err)
		return err
	}

	baseRequest, err := http.NewRequest(http.MethodPost, u.String(), nil)
	if err != nil {
		log.Error().Msgf("Error creating HTTP request template: %s", err)
		return err
	}

	baseRequest.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 (OktaOpenVPN)")
	baseRequest.Header.Set("Sec-Ch-Ua", `"Chromium";v="119", "Not?A_Brand";v="24"`)
	baseRequest.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	baseRequest.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	baseRequest.Header.Set("Content-Type", "application/json")
	baseRequest.Header.Set("Accept", "application/json")

	token := ""
	if auth.ProviderConfig != nil {
		token = auth.ProviderConfig.Token
	}
	baseRequest.Header.Set("Authorization", "SSWS "+token)

	if auth.UserConfig != nil && auth.UserConfig.ClientIp != "" {
		baseRequest.Header.Set("X-Forwarded-For", auth.UserConfig.ClientIp)
	}

	auth.baseRequest = baseRequest
	return nil
}

// only used by validator_test.go
// nolint:unused
func (auth *OktaAuthApi) getPool() *http.Client {
	return auth.pool
}

type preAuthRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type doAuthRequest struct {
	Fid        string `json:"fid"`
	StateToken string `json:"stateToken"`
	PassCode   string `json:"passCode"`
}

type cancelAuthRequest struct {
	StateToken string `json:"stateToken"`
}

// Do an http request to the Okta API using the path and payload provided
func (auth *OktaAuthApi) oktaReq(method string, path string, data any) (code int, jsonBody []byte, err error) {
	if auth.baseRequest == nil {
		if err := auth.initRequestState(); err != nil {
			return 0, nil, err
		}
	}
	if method == "" {
		method = http.MethodGet
	}

	r := auth.baseRequest.Clone(context.Background())
	r.Method = method
	r.URL.Path = "/api/v1" + path
	r.URL.RawPath = ""
	r.Body = nil
	r.ContentLength = 0
	r.GetBody = nil

	if method == http.MethodPost {
		jsonData, err := json.Marshal(data)
		if err != nil {
			log.Error().Msgf("Error marshaling request payload: %s", err)
			return 0, nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(jsonData))
		r.ContentLength = int64(len(jsonData))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(jsonData)), nil
		}
	}

	resp, err := auth.pool.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	jsonBody, err = io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseSize+1))
	if err != nil {
		log.Error().Msgf("Error reading Okta API response: %s", err)
		return 0, nil, err
	}
	if len(jsonBody) > maxAPIResponseSize {
		log.Error().Msgf("Okta API response exceeds maximum size of %d bytes", maxAPIResponseSize)
		return 0, nil, fmt.Errorf("okta API response exceeds maximum size of %d bytes", maxAPIResponseSize)
	}

	return resp.StatusCode, jsonBody, nil
}

// Call the preauth Okta API endpoint
func (auth *OktaAuthApi) preAuth() (int, []byte, error) {
	// https://developer.okta.com/docs/reference/api/authn/#primary-authentication-with-public-application
	log.Trace().Msg("oktaAuthApi.preAuth()")
	data := preAuthRequest{
		Username: auth.UserConfig.Username,
		Password: auth.UserConfig.Password,
	}
	return auth.oktaReq(http.MethodPost, "/authn", data)
}

// Call the MFA auth Okta API endpoint
func (auth *OktaAuthApi) doAuth(fid string, stateToken string) (int, []byte, error) {
	// https://developer.okta.com/docs/reference/api/authn/#verify-call-factor
	log.Trace().Msg("oktaAuthApi.doAuth()")
	path := "/authn/factors/" + fid + "/verify"
	data := doAuthRequest{
		Fid:        fid,
		StateToken: stateToken,
		PassCode:   auth.UserConfig.Passcode,
	}
	return auth.oktaReq(http.MethodPost, path, data)
}

// Cancel an authentication transaction
func (auth *OktaAuthApi) cancelAuth(stateToken string) {
	// https://developer.okta.com/docs/reference/api/authn/#cancel-transaction
	log.Trace().Msg("oktaAuthApi.cancelAuth()")
	data := cancelAuthRequest{
		StateToken: stateToken,
	}
	_, _, _ = auth.oktaReq(http.MethodPost, "/authn/cancel", data)
}

// parseAuthResponse takes a doAuth response, unmarshalls it,
// validate the struct fields and return it if validate
func parseAuthResponse(apiRes []byte) (AuthResponse, error) {
	var authRes AuthResponse
	err := json.Unmarshal(apiRes, &authRes)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("error unmarshaling Okta API response: %w", err)
	}

	err = responseValidator().Struct(authRes)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("error unmarshaling Okta API response: %w", err)
	}
	return authRes, nil
}

func (auth *OktaAuthApi) doAuthFirstStep(factor AuthFactor, stateToken string, ftype string) (AuthResponse, error) {
	log.Trace().Msgf("oktaAuthApi.doAuthFirstStep() %s %s", factor.Type, factor.Provider)
	code, apiRes, err := auth.doAuth(factor.Id, stateToken)
	if err != nil {
		return AuthResponse{}, fmt.Errorf("okta authentication request error: %w", err)
	}

	if code != 200 && code != 202 {
		var authResErr ErrorResponse
		var errorSummary string

		if err = json.Unmarshal(apiRes, &authResErr); err == nil {
			err = responseValidator().Struct(authResErr)
			if err == nil {
				if len(authResErr.Causes) > 0 {
					errorSummary = authResErr.Causes[0].Summary
				} else {
					errorSummary = authResErr.Summary
				}
			} else {
				errorSummary = fmt.Sprintf("HTTP status code %d", code)
			}
		} else {
			errorSummary = fmt.Sprintf("HTTP status code %d", code)
		}
		return AuthResponse{}, fmt.Errorf("%s %s (%s): %w",
			factor.Provider,
			ftype,
			errorSummary,
			fmt.Errorf("%s MFA failed", ftype))
	}

	return parseAuthResponse(apiRes)
}

// At first iteration and until the factorResult is different from WAITING
// keep retrying the Push MFA (we are waiting here that the user either accept or reject auth)
func (auth *OktaAuthApi) waitForPush(factor AuthFactor, stateToken string) (authRes AuthResponse, err error) {
	log.Trace().Msgf("oktaAuthApi.waitForPush() %s %s", factor.Type, factor.Provider)

	for checkCount := 0; checkCount == 0 || authRes.Result == "WAITING"; checkCount++ {
		if checkCount >= auth.ProviderConfig.MFAPushMaxRetries {
			return AuthResponse{}, fmt.Errorf("%s %w", factor.Provider, errors.New("push MFA timeout"))
		}

		time.Sleep(time.Duration(auth.ProviderConfig.MFAPushDelaySeconds) * time.Second)

		code, apiRes, err := auth.doAuth(factor.Id, stateToken)
		if err != nil {
			return AuthResponse{}, fmt.Errorf("okta authentication request error: %w", err)
		}
		if code != 200 && code != 202 {
			return AuthResponse{}, fmt.Errorf("%s push MFA invalid HTTP status code %d, %w",
				factor.Provider,
				code,
				errors.New("push MFA failed"))
		}

		authRes, err = parseAuthResponse(apiRes)
		if err != nil {
			return authRes, err
		}
		log.Debug().Msgf("waiForPush Okta response: {Status: %s, Result:%s}",
			authRes.Status,
			authRes.Result)
	}
	return authRes, nil
}
