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
	"fmt"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/OAtest"
	"gopkg.in/algolia/openvpn-auth-okta.v3/pkg/authApi"
	"gopkg.in/h2non/gock.v1"
)

var pin = []string{OAtest.TLSValidPinset}

const (
	testTLSPort     = "2449"
	cognitoEndpoint = "https://" + OAtest.TLSHost + ":" + testTLSPort
	clientID        = "client-id"
	clientSecret    = "client-secret"
	region          = "eu-west-1"
	username        = "dade.murphy@example.com"
	password        = "test_password"
	passcode        = "987654"
	ip              = "1.2.3.4"
	sessionID       = "session"
	aliasUsername   = "alias@example.com"
	canonicalUserID = "canonical-user-id"
	expectedHash    = "CtLPaH1TZ15GX/I92keD6UXY3Y2ApH0sg/ef1KqlOls="
)

type cognitoRequest struct {
	target       string
	payload      map[string]any
	status       int
	errorType    string
	responseFile string
}

type cognitoTest struct {
	testName       string
	loginUsername  string
	mfaRequired    bool
	passcode       string
	noClientSecret bool
	requests       []cognitoRequest
	errMsg         string
	errIs          error
}

func mockCognitoRequest(req cognitoRequest) {
	l := gock.New(cognitoEndpoint).
		Post("/").
		MatchHeader("X-Amz-Target", "AWSCognitoIdentityProviderService."+req.target).
		MatchType("application/x-amz-json-1.1").
		JSON(req.payload)
	response := l.Reply(req.status)
	if req.errorType != "" {
		response.SetHeader("X-Amzn-Errortype", req.errorType)
	}
	response.File(fmt.Sprintf("../../testing/fixtures/cognitoApi/%s", req.responseFile))
}

func initiatePayloadFor(loginUsername, secretHash string) map[string]any {
	params := map[string]any{
		"USERNAME": loginUsername,
		"PASSWORD": password,
	}
	if secretHash != "" {
		params["SECRET_HASH"] = secretHash
	}
	return map[string]any{
		"AuthFlow":       "USER_PASSWORD_AUTH",
		"ClientId":       clientID,
		"AuthParameters": params,
	}
}

func initiateRequestFor(loginUsername, secretHash string, status int, errorType, file string) cognitoRequest {
	return cognitoRequest{
		target:       "InitiateAuth",
		payload:      initiatePayloadFor(loginUsername, secretHash),
		status:       status,
		errorType:    errorType,
		responseFile: file,
	}
}

func initiateRequestWithHash(secretHash string, status int, errorType, file string) cognitoRequest {
	return initiateRequestFor(username, secretHash, status, errorType, file)
}

func initiateRequest(status int, errorType, file string) cognitoRequest {
	return initiateRequestWithHash(expectedHash, status, errorType, file)
}

func totpPayloadFor(challengeUsername, secretHash string) map[string]any {
	responses := map[string]any{
		"USERNAME":                challengeUsername,
		"SOFTWARE_TOKEN_MFA_CODE": passcode,
	}
	if secretHash != "" {
		responses["SECRET_HASH"] = secretHash
	}
	return map[string]any{
		"ChallengeName":      "SOFTWARE_TOKEN_MFA",
		"ClientId":           clientID,
		"Session":            sessionID,
		"ChallengeResponses": responses,
	}
}

func totpRequestFor(challengeUsername, secretHash string, status int, errorType, file string) cognitoRequest {
	return cognitoRequest{
		target:       "RespondToAuthChallenge",
		payload:      totpPayloadFor(challengeUsername, secretHash),
		status:       status,
		errorType:    errorType,
		responseFile: file,
	}
}

func totpRequest(status int, errorType, file string) cognitoRequest {
	return totpRequestFor(username, expectedHash, status, errorType, file)
}

func selectMfaPayloadFor(challengeUsername, secretHash string) map[string]any {
	responses := map[string]any{
		"USERNAME": challengeUsername,
		"ANSWER":   "SOFTWARE_TOKEN_MFA",
	}
	if secretHash != "" {
		responses["SECRET_HASH"] = secretHash
	}
	return map[string]any{
		"ChallengeName":      "SELECT_MFA_TYPE",
		"ClientId":           clientID,
		"Session":            sessionID,
		"ChallengeResponses": responses,
	}
}

func selectMfaRequestFor(challengeUsername, secretHash string, status int, errorType, file string) cognitoRequest {
	return cognitoRequest{
		target:       "RespondToAuthChallenge",
		payload:      selectMfaPayloadFor(challengeUsername, secretHash),
		status:       status,
		errorType:    errorType,
		responseFile: file,
	}
}

func selectMfaRequest(status int, errorType, file string) cognitoRequest {
	return selectMfaRequestFor(username, expectedHash, status, errorType, file)
}

func commonCognitoTest(authTests []cognitoTest, t *testing.T) {
	defer gock.Off()
	OAtest.StartTestHttpsServer(t, testTLSPort)
	for _, test := range authTests {
		t.Run(test.testName, func(t *testing.T) {
			gock.Clean()
			gock.CleanUnmatchedRequest()
			gock.Flush()

			apiCfg := &authApi.APIConfig{
				Url:                 cognitoEndpoint,
				UsernameSuffix:      "example.com",
				AssertPin:           pin,
				MFARequired:         test.mfaRequired,
				AllowUntrustedUsers: true,
			}
			loginUsername := test.loginUsername
			if loginUsername == "" {
				loginUsername = username
			}
			userCfg := &authApi.APIUserConfig{
				Username: loginUsername,
				Password: password,
				Passcode: test.passcode,
				ClientIp: ip,
			}
			providerCfg := &ProviderApiConfig{
				ClientId:     clientID,
				ClientSecret: clientSecret,
				Region:       region,
			}
			if test.noClientSecret {
				providerCfg.ClientSecret = ""
			}

			pool, err := apiCfg.ApiInitPool()
			require.NoError(t, err)
			gock.InterceptClient(pool)

			for _, req := range test.requests {
				mockCognitoRequest(req)
			}

			a := &CognitoAuthApi{
				ApiConfig:      apiCfg,
				UserConfig:     userCfg,
				ProviderConfig: providerCfg,
				pool:           pool,
			}
			require.NoError(t, a.Setup())
			assert.Same(t, pool, a.getPool())

			gock.DisableNetworking()
			err = a.Auth()
			if test.errMsg != "" {
				if assert.Error(t, err) {
					assert.EqualError(t, err, test.errMsg)
				}
			} else if test.errIs != nil {
				assert.ErrorIs(t, err, test.errIs)
			} else {
				assert.NoError(t, err)
			}
			assert.False(t, gock.HasUnmatchedRequest(), "Gock has unmatched requests")
			assert.False(t, gock.IsPending(), "Pending Gock requests")
			assert.True(t, gock.IsDone(), "Gock is not done")
		})
	}
}

func TestCognitoSecretHash(t *testing.T) {
	assert.Equal(t, expectedHash, computeSecretHash(clientID, clientSecret, username))
}

func TestCognitoErrorCauses(t *testing.T) {
	t.Run("InitiateAuth invalid credentials keeps cause", func(t *testing.T) {
		cause := &types.NotAuthorizedException{Message: aws.String("Incorrect username or password.")}
		err := mapInitiateError(cause)
		assert.EqualError(t, err, "cognito authentication failed: invalid credentials")
		var target *types.NotAuthorizedException
		assert.ErrorAs(t, err, &target)
	})

	t.Run("TOTP failure keeps cause and sentinel", func(t *testing.T) {
		cause := &types.CodeMismatchException{Message: aws.String("Invalid verification code.")}
		err := mapTOTPError(cause)
		assert.ErrorIs(t, err, authApi.ErrTOTPFailed)
		var target *types.CodeMismatchException
		assert.ErrorAs(t, err, &target)
	})

	t.Run("TOTP session rejection is not a TOTP failure", func(t *testing.T) {
		cause := &types.NotAuthorizedException{Message: aws.String("Invalid session.")}
		err := mapTOTPError(cause)
		assert.NotErrorIs(t, err, authApi.ErrTOTPFailed)
		assert.EqualError(t, err, "cognito TOTP MFA session rejected: NotAuthorizedException: Invalid session.")
		var target *types.NotAuthorizedException
		assert.ErrorAs(t, err, &target)
	})

	t.Run("MFA selection failure keeps cause and sentinel", func(t *testing.T) {
		cause := &types.NotAuthorizedException{Message: aws.String("Invalid session.")}
		err := mapSelectionError(cause)
		assert.ErrorIs(t, err, authApi.ErrMFAUnavailable)
		var target *types.NotAuthorizedException
		assert.ErrorAs(t, err, &target)
	})

	t.Run("Non-API errors keep causes", func(t *testing.T) {
		cause := errors.New("network down")
		tests := []struct {
			name    string
			mapErr  func(error) error
			wantMsg string
		}{
			{
				name:    "InitiateAuth",
				mapErr:  mapInitiateError,
				wantMsg: "cognito authentication failed: network down",
			},
			{
				name:    "TOTP",
				mapErr:  mapTOTPError,
				wantMsg: "cognito TOTP MFA authentication failed: network down",
			},
			{
				name:    "MFA selection",
				mapErr:  mapSelectionError,
				wantMsg: "cognito MFA selection failed: network down",
			},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				err := test.mapErr(cause)
				assert.EqualError(t, err, test.wantMsg)
				assert.ErrorIs(t, err, cause)
			})
		}
	})

	t.Run("API error without message", func(t *testing.T) {
		assert.Equal(t, "NotAuthorizedException", describeCognitoError(&types.NotAuthorizedException{}))
	})
}

func TestCognitoAccessors(t *testing.T) {
	a := New()
	assert.Same(t, a.ApiConfig, a.GetApiConfig())
	assert.Same(t, a.UserConfig, a.GetUserConfig())
	assert.Equal(t, "Cognito", a.GetApiConfig().Provider)
}

func TestCognitoChallengeErrorEmpty(t *testing.T) {
	a := New()
	assert.EqualError(t, a.challengeError(""),
		"cognito authentication returned no result or challenge")
}

func TestCognitoAvailableMFAChoices(t *testing.T) {
	fallback := []types.ChallengeNameType{types.ChallengeNameTypeSoftwareTokenMfa}
	assert.Equal(t, fallback, availableMFAChoices(map[string]string{}, fallback))

	assert.Equal(t,
		[]types.ChallengeNameType{types.ChallengeNameTypeSmsMfa, types.ChallengeNameTypeSoftwareTokenMfa},
		availableMFAChoices(map[string]string{
			"MFAS_CAN_CHOOSE": `["SMS_MFA","SOFTWARE_TOKEN_MFA"]`,
		}, fallback),
	)
	assert.Empty(t, availableMFAChoices(map[string]string{"MFAS_CAN_CHOOSE": "not-json"}, fallback))
}

func TestCognitoCanonicalChallengeUsername(t *testing.T) {
	assert.Equal(t,
		canonicalUserID,
		canonicalChallengeUsername(map[string]string{
			"USER_ID_FOR_SRP": canonicalUserID,
			"USERNAME":        aliasUsername,
		}, username),
	)
	assert.Equal(t,
		username,
		canonicalChallengeUsername(map[string]string{"USERNAME": username}, aliasUsername),
	)
	assert.Equal(t, aliasUsername, canonicalChallengeUsername(map[string]string{}, aliasUsername))
}

func TestCognitoAuthLogin(t *testing.T) {
	authTests := []cognitoTest{
		{
			testName: "Login success with client secret",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName:       "Login success without client secret",
			noClientSecret: true,
			requests: []cognitoRequest{
				initiateRequestWithHash("", http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName:    "Login success without MFA when MFA required",
			mfaRequired: true,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "auth_success.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName: "Invalid credentials",
			requests: []cognitoRequest{
				initiateRequest(http.StatusBadRequest, "NotAuthorizedException", "invalid_credentials.json"),
			},
			errMsg: "cognito authentication failed: invalid credentials",
		},
		{
			testName: "Unknown user returns generic credentials error",
			requests: []cognitoRequest{
				initiateRequest(http.StatusBadRequest, "UserNotFoundException", "user_not_found.json"),
			},
			errMsg: "cognito authentication failed: invalid credentials",
		},
		{
			testName: "Password reset required",
			requests: []cognitoRequest{
				initiateRequest(http.StatusBadRequest, "PasswordResetRequiredException", "password_reset_required.json"),
			},
			errMsg: "cognito authentication failed: password reset required",
		},
		{
			testName: "User not confirmed",
			requests: []cognitoRequest{
				initiateRequest(http.StatusBadRequest, "UserNotConfirmedException", "user_not_confirmed.json"),
			},
			errMsg: "cognito authentication failed: user not confirmed",
		},
		{
			testName: "Rate limit response is not retried",
			requests: []cognitoRequest{
				initiateRequest(http.StatusBadRequest, "TooManyRequestsException", "too_many_requests.json"),
			},
			errMsg: "cognito authentication failed: TooManyRequestsException: Too many requests.",
		},
		{
			testName: "Server error is not retried",
			requests: []cognitoRequest{
				initiateRequest(http.StatusInternalServerError, "InternalErrorException", "server_error.json"),
			},
			errMsg: "cognito authentication failed: InternalErrorException: Internal server error.",
		},
		{
			testName: "Login response without token is rejected",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "empty_auth_result.json"),
			},
			errMsg: "cognito authentication returned no token",
		},
	}
	commonCognitoTest(authTests, t)
}

func TestCognitoAuthMFA(t *testing.T) {
	authTests := []cognitoTest{
		{
			testName: "TOTP MFA success",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName:      "TOTP MFA uses canonical challenge username",
			loginUsername: aliasUsername,
			passcode:      passcode,
			requests: []cognitoRequest{
				initiateRequestFor(aliasUsername, computeSecretHash(clientID, clientSecret, aliasUsername), http.StatusOK, "", "mfa_required_alias.json"),
				totpRequestFor(canonicalUserID, computeSecretHash(clientID, clientSecret, canonicalUserID), http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName:      "Select MFA type uses canonical challenge username",
			loginUsername: aliasUsername,
			passcode:      passcode,
			requests: []cognitoRequest{
				initiateRequestFor(aliasUsername, computeSecretHash(clientID, clientSecret, aliasUsername), http.StatusOK, "", "select_mfa_type_alias.json"),
				selectMfaRequestFor(canonicalUserID, computeSecretHash(clientID, clientSecret, canonicalUserID), http.StatusOK, "", "mfa_selected_totp.json"),
				totpRequestFor(canonicalUserID, computeSecretHash(clientID, clientSecret, canonicalUserID), http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName: "TOTP MFA invalid code",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "CodeMismatchException", "totp_invalid.json"),
			},
			errIs: authApi.ErrTOTPFailed,
		},
		{
			testName: "TOTP MFA expired code",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "ExpiredCodeException", "totp_expired.json"),
			},
			errIs: authApi.ErrTOTPFailed,
		},
		{
			testName: "TOTP MFA session rejected is not a TOTP failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "NotAuthorizedException", "invalid_session.json"),
			},
			errMsg: "cognito TOTP MFA session rejected: NotAuthorizedException: Invalid session for the user, session is expired.",
		},
		{
			testName: "TOTP MFA generic API failure is not a TOTP failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusInternalServerError, "InternalErrorException", "server_error.json"),
			},
			errMsg: "cognito TOTP MFA failed: InternalErrorException: Internal server error.",
		},
		{
			testName: "TOTP MFA not enrolled",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "SoftwareTokenMFANotFoundException", "totp_not_found.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "TOTP MFA rate limit is not a TOTP failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "TooManyRequestsException", "too_many_requests.json"),
			},
			errMsg: "cognito TOTP MFA failed: TooManyRequestsException: Too many requests.",
		},
		{
			testName: "TOTP MFA limit exceeded is not a TOTP failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "LimitExceededException", "limit_exceeded.json"),
			},
			errMsg: "cognito TOTP MFA failed: LimitExceededException: Limit exceeded.",
		},
		{
			testName: "TOTP MFA enrollment required by API",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusBadRequest, "EnableSoftwareTokenMFAException", "enable_totp_mfa.json"),
			},
			errIs: authApi.ErrEnrollNeeded,
		},
		{
			testName: "TOTP MFA challenge without session",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required_no_session.json"),
			},
			errIs: authApi.ErrTOTPFailed,
		},
		{
			testName: "TOTP MFA response without token",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusOK, "", "empty_auth_result.json"),
			},
			errIs: authApi.ErrTOTPFailed,
		},
		{
			testName: "TOTP MFA response requesting MFA setup",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusOK, "", "mfa_setup.json"),
			},
			errIs: authApi.ErrEnrollNeeded,
		},
		{
			testName: "TOTP MFA required without passcode",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_required.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "MFA setup required",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "mfa_setup.json"),
			},
			errIs: authApi.ErrEnrollNeeded,
		},
		{
			testName: "SMS MFA unsupported",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "sms_mfa.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "Email OTP unsupported",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "email_otp.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "Unknown challenge rejected",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "unknown_challenge.json"),
			},
			errMsg: "cognito authentication failed: unsupported challenge CUSTOM_CHALLENGE",
		},
		{
			testName: "New password required",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "new_password_required.json"),
			},
			errMsg: "cognito authentication failed: new password required",
		},
		{
			testName: "Select MFA type then TOTP success",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusOK, "", "mfa_required.json"),
				totpRequest(http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName: "Select MFA type without passcode",
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "Select MFA type without TOTP available",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type_no_totp.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "Select MFA type authorization failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusBadRequest, "NotAuthorizedException", "invalid_credentials.json"),
			},
			errIs: authApi.ErrMFAUnavailable,
		},
		{
			testName: "Select MFA type API failure",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusInternalServerError, "InternalErrorException", "server_error.json"),
			},
			errMsg: "cognito MFA selection failed: InternalErrorException: Internal server error.",
		},
		{
			testName:    "Select MFA type returning tokens when MFA required",
			mfaRequired: true,
			passcode:    passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusOK, "", "auth_success.json"),
			},
			errIs: authApi.ErrMFARequired,
		},
		{
			testName: "Select MFA type returning tokens",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusOK, "", "auth_success.json"),
			},
		},
		{
			testName: "Select MFA type response without result",
			passcode: passcode,
			requests: []cognitoRequest{
				initiateRequest(http.StatusOK, "", "select_mfa_type.json"),
				selectMfaRequest(http.StatusOK, "", "empty_auth_result.json"),
			},
			errMsg: "cognito authentication returned no result or challenge",
		},
	}
	commonCognitoTest(authTests, t)
}

func TestCognitoSetupFailsClosed(t *testing.T) {
	OAtest.StartTestHttpsServer(t, testTLSPort)

	tests := []struct {
		name    string
		url     string
		region  string
		wantErr string
	}{
		{
			name:    "HTTP URL rejected",
			url:     "http://127.0.0.1:" + testTLSPort,
			region:  region,
			wantErr: "must be https",
		},
		{
			name:    "Invalid URL",
			url:     "http://",
			region:  region,
			wantErr: "invalid auth API URL",
		},
		{
			name:    "URL with path rejected",
			url:     cognitoEndpoint + "/some/path",
			region:  region,
			wantErr: "must not contain a path",
		},
		{
			name:    "URL with query rejected",
			url:     cognitoEndpoint + "?foo=bar",
			region:  region,
			wantErr: "must not contain a path, query",
		},
		{
			name:    "URL with user info rejected",
			url:     "https://user@127.0.0.1:" + testTLSPort,
			region:  region,
			wantErr: "must not contain a path, query",
		},
		{
			name:    "Missing region",
			url:     cognitoEndpoint,
			region:  "",
			wantErr: "missing param Region",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a := New()
			a.ApiConfig.Url = test.url
			a.ApiConfig.AssertPin = pin
			a.ProviderConfig = &ProviderApiConfig{
				ClientId: clientID,
				Region:   test.region,
			}
			err := a.Setup()
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.wantErr)
			assert.Nil(t, a.client)
		})
	}
}
