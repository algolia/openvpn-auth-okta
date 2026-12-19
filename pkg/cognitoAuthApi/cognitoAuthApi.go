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
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/smithy-go"
	"github.com/phuslu/log"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
)

type ProviderApiConfig struct {
	// Cognito user pool application client ID
	ClientId string

	// Optional Cognito user pool application client secret
	ClientSecret string

	// AWS region of the Cognito user pool
	Region string
}

type CognitoAuthApi struct {
	ApiConfig      *authApi.APIConfig
	UserConfig     *authApi.APIUserConfig
	ProviderConfig *ProviderApiConfig
	pool           *http.Client
	client         *cognitoidentityprovider.Client
}

func New() *CognitoAuthApi {
	return &CognitoAuthApi{
		ApiConfig: &authApi.APIConfig{
			Provider:            "Cognito",
			AllowUntrustedUsers: false,
			MFARequired:         false,
			TOTPFallbackToPush:  false,
		},
		UserConfig: &authApi.APIUserConfig{},
	}
}

func (auth *CognitoAuthApi) GetApiConfig() *authApi.APIConfig {
	return auth.ApiConfig
}

func (auth *CognitoAuthApi) GetUserConfig() *authApi.APIUserConfig {
	return auth.UserConfig
}

// computeSecretHash returns the Cognito SECRET_HASH required by confidential
// application clients: Base64(HMAC-SHA256(ClientSecret, Username+ClientId)).
func computeSecretHash(clientID, clientSecret, username string) string {
	mac := hmac.New(sha256.New, []byte(clientSecret))
	_, _ = mac.Write([]byte(username + clientID))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func describeCognitoError(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		if msg := apiErr.ErrorMessage(); msg != "" {
			return fmt.Sprintf("%s: %s", apiErr.ErrorCode(), msg)
		}
		return apiErr.ErrorCode()
	}
	return err.Error()
}

// cognitoError keeps provider-facing messages stable while preserving wrapped
// errors for errors.Is and errors.As.
type cognitoError struct {
	message string
	causes  []error
}

func (e *cognitoError) Error() string {
	return e.message
}

func (e *cognitoError) Unwrap() []error {
	return e.causes
}

func newCognitoError(message string, causes ...error) error {
	return &cognitoError{message: message, causes: causes}
}

func hasAuthenticationResult(result *types.AuthenticationResultType) bool {
	return result != nil && result.AccessToken != nil && *result.AccessToken != ""
}

func (auth *CognitoAuthApi) clientID() *string {
	return aws.String(auth.ProviderConfig.ClientId)
}

func (auth *CognitoAuthApi) secretHashFor(username string) string {
	if auth.ProviderConfig.ClientSecret == "" {
		return ""
	}
	return computeSecretHash(
		auth.ProviderConfig.ClientId,
		auth.ProviderConfig.ClientSecret,
		username,
	)
}

func (auth *CognitoAuthApi) secretHash() string {
	return auth.secretHashFor(auth.UserConfig.Username)
}

// canonicalChallengeUsername returns the username Cognito expects in challenge
// responses. USER_ID_FOR_SRP is the canonical username even when the user
// signed in with an email or phone alias.
func canonicalChallengeUsername(challengeParameters map[string]string, fallback string) string {
	for _, key := range []string{"USER_ID_FOR_SRP", "USERNAME"} {
		if username := challengeParameters[key]; username != "" {
			return username
		}
	}
	return fallback
}

func mapInitiateError(err error) error {
	var notAuthorized *types.NotAuthorizedException
	var userNotFound *types.UserNotFoundException
	if errors.As(err, &notAuthorized) || errors.As(err, &userNotFound) {
		// Avoid leaking whether the username exists.
		log.Debug().Msgf("Cognito authentication rejected: %s", describeCognitoError(err))
		return newCognitoError("cognito authentication failed: invalid credentials", err)
	}

	var passwordReset *types.PasswordResetRequiredException
	if errors.As(err, &passwordReset) {
		log.Warn().Msg("Cognito password reset required")
		return newCognitoError("cognito authentication failed: password reset required", err)
	}

	var userNotConfirmed *types.UserNotConfirmedException
	if errors.As(err, &userNotConfirmed) {
		log.Warn().Msg("Cognito user not confirmed")
		return newCognitoError("cognito authentication failed: user not confirmed", err)
	}

	var tooManyRequests *types.TooManyRequestsException
	var limitExceeded *types.LimitExceededException
	if errors.As(err, &tooManyRequests) || errors.As(err, &limitExceeded) {
		desc := describeCognitoError(err)
		log.Warn().Msgf("Cognito rate limit exceeded: %s", desc)
		return newCognitoError(fmt.Sprintf("cognito authentication failed: %s", desc), err)
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		desc := describeCognitoError(err)
		log.Error().Msgf("Cognito authentication failed: %s", desc)
		return newCognitoError(fmt.Sprintf("cognito authentication failed: %s", desc), err)
	}
	log.Error().Msgf("Cognito authentication failed: %s", err)
	return fmt.Errorf("cognito authentication failed: %w", err)
}

func mapTOTPError(err error) error {
	var codeMismatch *types.CodeMismatchException
	var expiredCode *types.ExpiredCodeException
	if errors.As(err, &codeMismatch) || errors.As(err, &expiredCode) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("Cognito TOTP MFA authentication failed: %s", desc)
		return newCognitoError(
			fmt.Sprintf("cognito TOTP MFA authentication failed: %s, %s", desc, authApi.ErrTOTPFailed),
			err,
			authApi.ErrTOTPFailed,
		)
	}

	var notAuthorized *types.NotAuthorizedException
	if errors.As(err, &notAuthorized) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("Cognito TOTP MFA session rejected: %s", desc)
		return newCognitoError(
			fmt.Sprintf("cognito TOTP MFA session rejected: %s", desc),
			err,
		)
	}

	var tokenNotFound *types.SoftwareTokenMFANotFoundException
	var methodNotFound *types.MFAMethodNotFoundException
	if errors.As(err, &tokenNotFound) || errors.As(err, &methodNotFound) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("No Cognito TOTP MFA available: %s", desc)
		return newCognitoError(
			fmt.Sprintf("no cognito TOTP MFA available: %s, %s", desc, authApi.ErrMFAUnavailable),
			err,
			authApi.ErrMFAUnavailable,
		)
	}

	var enableToken *types.EnableSoftwareTokenMFAException
	if errors.As(err, &enableToken) {
		desc := describeCognitoError(err)
		log.Warn().Msg("Cognito TOTP MFA enrollment required")
		return newCognitoError(
			fmt.Sprintf("cognito TOTP MFA enrollment required: %s, %s", desc, authApi.ErrEnrollNeeded),
			err,
			authApi.ErrEnrollNeeded,
		)
	}

	var tooManyRequests *types.TooManyRequestsException
	var limitExceeded *types.LimitExceededException
	if errors.As(err, &tooManyRequests) || errors.As(err, &limitExceeded) {
		desc := describeCognitoError(err)
		log.Warn().Msgf("Cognito TOTP MFA rate limit exceeded: %s", desc)
		return newCognitoError(fmt.Sprintf("cognito TOTP MFA failed: %s", desc), err)
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("Cognito TOTP MFA failed: %s", desc)
		return newCognitoError(
			fmt.Sprintf("cognito TOTP MFA failed: %s", desc),
			err,
		)
	}
	return fmt.Errorf("cognito TOTP MFA authentication failed: %w", err)
}

func mapSelectionError(err error) error {
	var notAuthorized *types.NotAuthorizedException
	if errors.As(err, &notAuthorized) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("Cognito MFA selection failed: %s", desc)
		return newCognitoError(
			fmt.Sprintf("cognito MFA selection failed: %s, %s", desc, authApi.ErrMFAUnavailable),
			err,
			authApi.ErrMFAUnavailable,
		)
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		desc := describeCognitoError(err)
		log.Debug().Msgf("Cognito MFA selection failed: %s", desc)
		return newCognitoError(fmt.Sprintf("cognito MFA selection failed: %s", desc), err)
	}
	return fmt.Errorf("cognito MFA selection failed: %w", err)
}

func (auth *CognitoAuthApi) verifyTOTP(session *string, challengeUsername string) error {
	log.Trace().Msg("cognitoAuthApi.verifyTOTP()")
	if session == nil || *session == "" {
		return fmt.Errorf("cognito TOTP MFA challenge returned no session, %w", authApi.ErrTOTPFailed)
	}
	if auth.UserConfig.Passcode == "" {
		return fmt.Errorf("cognito TOTP MFA requires a passcode, %w", authApi.ErrMFAUnavailable)
	}

	log.Info().Msg("Running Cognito TOTP MFA")
	challengeResponses := map[string]string{
		"USERNAME":                challengeUsername,
		"SOFTWARE_TOKEN_MFA_CODE": auth.UserConfig.Passcode,
	}
	if secretHash := auth.secretHashFor(challengeUsername); secretHash != "" {
		challengeResponses["SECRET_HASH"] = secretHash
	}

	output, err := auth.client.RespondToAuthChallenge(context.Background(), &cognitoidentityprovider.RespondToAuthChallengeInput{
		ChallengeName:      types.ChallengeNameTypeSoftwareTokenMfa,
		ClientId:           auth.clientID(),
		Session:            session,
		ChallengeResponses: challengeResponses,
	})
	if err != nil {
		return mapTOTPError(err)
	}
	if hasAuthenticationResult(output.AuthenticationResult) {
		log.Info().Msg("Access authorized")
		return nil
	}
	if output.ChallengeName != "" {
		return auth.challengeError(output.ChallengeName)
	}
	return fmt.Errorf("cognito TOTP MFA returned no token, %w", authApi.ErrTOTPFailed)
}

func (auth *CognitoAuthApi) selectMfaType(session *string, availableChallenges []types.ChallengeNameType, challengeUsername string) error {
	log.Trace().Msg("cognitoAuthApi.selectMfaType()")
	if auth.UserConfig.Passcode == "" {
		return fmt.Errorf("cognito TOTP MFA requires a passcode, %w", authApi.ErrMFAUnavailable)
	}
	if !slices.Contains(availableChallenges, types.ChallengeNameTypeSoftwareTokenMfa) {
		return fmt.Errorf("no cognito TOTP MFA available in MFA selection challenge, %w", authApi.ErrMFAUnavailable)
	}
	if session == nil || *session == "" {
		return fmt.Errorf("cognito MFA selection challenge returned no session, %w", authApi.ErrMFAUnavailable)
	}

	challengeResponses := map[string]string{
		"USERNAME": challengeUsername,
		"ANSWER":   string(types.ChallengeNameTypeSoftwareTokenMfa),
	}
	if secretHash := auth.secretHashFor(challengeUsername); secretHash != "" {
		challengeResponses["SECRET_HASH"] = secretHash
	}

	output, err := auth.client.RespondToAuthChallenge(context.Background(), &cognitoidentityprovider.RespondToAuthChallengeInput{
		ChallengeName:      types.ChallengeNameTypeSelectMfaType,
		ClientId:           auth.clientID(),
		Session:            session,
		ChallengeResponses: challengeResponses,
	})
	if err != nil {
		return mapSelectionError(err)
	}
	if output.ChallengeName == types.ChallengeNameTypeSoftwareTokenMfa {
		nextUsername := canonicalChallengeUsername(output.ChallengeParameters, challengeUsername)
		return auth.verifyTOTP(output.Session, nextUsername)
	}
	if hasAuthenticationResult(output.AuthenticationResult) {
		if auth.ApiConfig.MFARequired {
			log.Warn().Msg("allowed without MFA but MFA is required - rejected")
			return authApi.ErrMFARequired
		}
		log.Info().Msg("Access authorized")
		return nil
	}
	return auth.challengeError(output.ChallengeName)
}

func (auth *CognitoAuthApi) challengeError(challenge types.ChallengeNameType) error {
	switch challenge {
	case types.ChallengeNameTypeMfaSetup:
		log.Warn().Msg("Cognito MFA enrollment required")
		return authApi.ErrEnrollNeeded
	case types.ChallengeNameTypeSmsMfa, types.ChallengeNameTypeSmsOtp, types.ChallengeNameTypeEmailOtp:
		log.Warn().Msgf("Cognito %s MFA is not supported", challenge)
		return fmt.Errorf("cognito %s MFA is not supported, %w", challenge, authApi.ErrMFAUnavailable)
	case types.ChallengeNameTypeNewPasswordRequired:
		log.Warn().Msg("Cognito new password required")
		return errors.New("cognito authentication failed: new password required")
	case "":
		return errors.New("cognito authentication returned no result or challenge")
	default:
		log.Warn().Msgf("Cognito unsupported challenge: %s", challenge)
		return fmt.Errorf("cognito authentication failed: unsupported challenge %s", challenge)
	}
}

func availableMFAChoices(challengeParameters map[string]string, availableChallenges []types.ChallengeNameType) []types.ChallengeNameType {
	raw, ok := challengeParameters["MFAS_CAN_CHOOSE"]
	if !ok || raw == "" {
		return availableChallenges
	}

	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		log.Warn().Msgf("Invalid Cognito MFAS_CAN_CHOOSE value: %s", err)
		return nil
	}
	choices := make([]types.ChallengeNameType, 0, len(names))
	for _, name := range names {
		choices = append(choices, types.ChallengeNameType(name))
	}
	return choices
}

func (auth *CognitoAuthApi) handleChallenge(challenge types.ChallengeNameType, session *string, challengeParameters map[string]string, availableChallenges []types.ChallengeNameType) error {
	log.Trace().Msgf("cognitoAuthApi.handleChallenge() %s", challenge)
	challengeUsername := canonicalChallengeUsername(challengeParameters, auth.UserConfig.Username)
	switch challenge {
	case types.ChallengeNameTypeSoftwareTokenMfa:
		return auth.verifyTOTP(session, challengeUsername)
	case types.ChallengeNameTypeSelectMfaType:
		choices := availableMFAChoices(challengeParameters, availableChallenges)
		return auth.selectMfaType(session, choices, challengeUsername)
	default:
		return auth.challengeError(challenge)
	}
}

// Auth authenticates the user against the Amazon Cognito user pool API using
// the USER_PASSWORD_AUTH flow and verifies SOFTWARE_TOKEN_MFA (TOTP) if
// required.
func (auth *CognitoAuthApi) Auth() error {
	log.Trace().Msg("cognitoAuthApi.Auth()")
	log.Info().Msg("Authenticating")

	secretHash := auth.secretHash()
	authParameters := map[string]string{
		"USERNAME": auth.UserConfig.Username,
		"PASSWORD": auth.UserConfig.Password,
	}
	if secretHash != "" {
		authParameters["SECRET_HASH"] = secretHash
	}

	output, err := auth.client.InitiateAuth(context.Background(), &cognitoidentityprovider.InitiateAuthInput{
		AuthFlow:       types.AuthFlowTypeUserPasswordAuth,
		ClientId:       auth.clientID(),
		AuthParameters: authParameters,
	})
	if err != nil {
		return mapInitiateError(err)
	}

	if hasAuthenticationResult(output.AuthenticationResult) {
		if auth.ApiConfig.MFARequired {
			log.Warn().Msg("allowed without MFA but MFA is required - rejected")
			return authApi.ErrMFARequired
		}
		log.Info().Msg("Access authorized")
		return nil
	}

	if output.ChallengeName != "" {
		log.Debug().Msgf("Cognito challenge required: %s", output.ChallengeName)
		return auth.handleChallenge(output.ChallengeName, output.Session, output.ChallengeParameters, output.AvailableChallenges)
	}

	if output.AuthenticationResult != nil {
		return errors.New("cognito authentication returned no token")
	}
	return errors.New("cognito authentication returned no result or challenge")
}
