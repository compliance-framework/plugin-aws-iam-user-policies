# METADATA
# title: IAM users with a console password must have MFA enabled
# description: Every IAM user that can sign in to the AWS console with a password must have an MFA device, so a stolen password alone is not enough to sign in.
# custom:
#   controls:
#     - ctrl-cc6-1-004
#     - ctrl-cc6-1-005
#   cis_aws_foundations_v3:
#     - "1.10"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_console_user_mfa

# Users created after AWS built the (cached, up to 4 hours old) credential
# report have no credential data yet: skip rather than guess.
skip_reason := "user is not in the IAM credential report yet" if {
	input.resource_type == "iam-user"
	input.in_credential_report == false
}

violation[{"id": "console_user_without_mfa"}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	input.password_enabled == true
	not input.mfa_active == true
}

title := "IAM users with a console password must have MFA enabled"
description := "Every IAM user that can sign in to the AWS console with a password must have an MFA device, so a stolen password alone is not enough to sign in."

risk_templates := [{
	"name": "IAM console user without MFA",
	"title": "IAM user can sign in to the console without MFA",
	"statement": "A phished, guessed or reused password is enough to sign in as this user and use every permission it holds.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["console_user_without_mfa"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-308",
			"title": "Use of Single-factor Authentication",
			"url": "https://cwe.mitre.org/data/definitions/308.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1078.004",
			"title": "Valid Accounts: Cloud Accounts",
			"url": "https://attack.mitre.org/techniques/T1078/004/",
		},
	],
	"remediation": {
		"title": "Enable MFA or remove the console password",
		"description": "Have the user register an MFA device, or remove the console password if the user does not need console access. Prefer federated sign-in through IAM Identity Center.",
		"tasks": [
			{"title": "Ask the user to register an MFA device (passkey, hardware key or authenticator app)"},
			{"title": "Attach a policy that denies actions without aws:MultiFactorAuthPresent until MFA is registered"},
			{"title": "Remove the login profile if console access is not needed"},
		],
	},
}]
