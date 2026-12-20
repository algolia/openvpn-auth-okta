[General]
## Set the out log level
## Allowed values: TRACE, DEBUG, INFO, WARN, ERROR
## (Optional, default: INFO)
LogLevel: INFO

## MFA provider to use
## Allowed values: Okta, Duo, Auth0, Cognito, Keycloak
## (Required)
Provider: Okta

## The URL for your provider instance
## For Cognito, use the user pool endpoint (https://cognito-idp.<region>.amazonaws.com)
## For Keycloak, use the Keycloak base URL (optional /auth prefix allowed)
## (Required)
# Url: https://example.okta.com
Url:

## A suffix to be appended to the end of user names
## before the attempting authentication against the provider.
##   For example: If this was set to 'example.com', a user with a
##   certificate / username identifiying them as 'first.last' would be authenticated
##   against the provider as 'first.last@example.com'.
## (Optional, default: "")
# UsernameSuffix: example.com

## Do not require usernames to come from client-side SSL certificates.
## NOT RECCOMMENDED FOR PRODUCTION ENVIRONMENTS
## (Optional, default: False)
# AllowUntrustedUsers: True

## Always request MFA validation (TOTP or PUSH)
## If PreAuth is successful without MFA challenge, user will be rejected
## (Optional, default: False)
# MFARequired: True

## If a passcode is provided and TOTP MFA fails, try Push MFA
## (Optional, default: False)
TOTPFallbackToPush: False

## Character used to separate VPN password from TOTP (passcode)
## (Optional, default: "")
PasscodeSeparator:

[OktaAPI]
## The API Token for your Okta instace
## (Required for Okta)
# Token: 01Abcd2efGHIjKl3m4NoPQrstu5vwxYZ_AbcdefGHi
Token:

## Configure what groups are allowed to connect to server (comma separated list)
## (Optional, default: "")
# AllowedGroups: vpnusers, developers

## Configure how many retries to poll Okta for results of an Okta Verify Push are allowed
## Must be greater than 0
## (Optional, default: 20)
# MFAPushMaxRetries: 20

## Configure how many seconds to wait between Okta Verify Push retries
## Must be greater than 0
## (Optional, default: 3)
# MFAPushDelaySeconds: 3

[DuoAPI]
## Duo Integration key and secret key
## (Required for Duo)
# Ikey: DIXXXXXXXXXXXXXXXXXX
Ikey:
# Skey: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
Skey:

## Timeout in seconds for Duo API calls
## (Optional, default: 30)
# Timeout: 30

[Auth0API]
## Auth0 application client ID and client secret
## (Required for Auth0)
# ClientId: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ClientId:
# ClientSecret: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ClientSecret:

## Auth0 connection realm (uses the password-realm grant when set)
## (Optional, default: "")
# Realm: my-connection

## Auth0 API audience
## (Optional, default: "")
# Audience: https://api.example.com

## OAuth scope to request
## (Optional, default: "")
# Scope: openid profile

## Configure how many retries to poll Auth0 for results of an OOB Push are allowed
## Must be greater than 0
## (Optional, default: 20)
# MFAPushMaxRetries: 20

## Configure how many seconds to wait between Auth0 Push retries
## Must be greater than 0
## (Optional, default: 3)
# MFAPushDelaySeconds: 3

[CognitoAPI]
## Cognito user pool application client ID
## (Required for Cognito)
# ClientId: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ClientId:

## Cognito user pool application client secret
## Leave empty for public application clients without a secret
## (Optional, default: "")
# ClientSecret: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ClientSecret:

## AWS region of the Cognito user pool
## (Required for Cognito)
# Region: eu-west-1
Region:

[KeycloakAPI]
## Keycloak OIDC client ID
## (Required for Keycloak)
# ClientId: openvpn
ClientId:

## Keycloak client secret (confidential client)
## Leave empty for public clients
## (Optional, default: "")
# ClientSecret: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ClientSecret:

## Keycloak realm
## (Required for Keycloak)
# Realm: openvpn
Realm:

## Number of digits in Keycloak OTP codes
## Allowed values: 6, 8
## (Optional, default: 6)
# OTPLength: 6

## When General/MFARequired is true, Keycloak access or ID tokens must carry an
## "amr" claim containing "otp". Enable the Keycloak AMR protocol mapper for the
## client/client scope and map OTP authentication to reference value "otp", or
## logins fail closed.

## Optional OIDC scope
## (Optional, default: "")
# Scope: openid profile email
Scope:
