package compliance_framework.iam_require_console_user_mfa

user(overrides) := object.union(
	{"resource_type": "iam-user", "in_credential_report": true, "password_enabled": true, "mfa_active": true},
	overrides,
)

test_iam_require_console_user_mfa_pass if {
	count(violation) == 0 with input as user({})
}

test_iam_require_console_user_mfa_pass_no_console_password if {
	count(violation) == 0 with input as user({"password_enabled": false, "mfa_active": false})
}

test_iam_require_console_user_mfa_fail if {
	violation[{"id": "console_user_without_mfa"}] with input as user({"mfa_active": false})
}

test_iam_require_console_user_mfa_skip_not_in_report if {
	skip_reason == "user is not in the IAM credential report yet" with input as user({"in_credential_report": false, "mfa_active": false})
	count(violation) == 0 with input as user({"in_credential_report": false, "mfa_active": false})
}

test_iam_require_console_user_mfa_no_skip_when_in_report if {
	not skip_reason with input as user({})
}
