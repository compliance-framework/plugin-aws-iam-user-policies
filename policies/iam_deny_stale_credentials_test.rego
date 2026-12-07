package compliance_framework.iam_deny_stale_credentials

now := time.parse_rfc3339_ns("2026-12-07T00:00:00Z")

# 45 days before now.
limit_edge := "2026-10-23T00:00:00Z"

just_past_limit := "2026-10-22T23:59:59Z"

key(slot, overrides) := object.union({"slot": slot, "active": false, "last_rotated": null, "last_used_date": null}, overrides)

user(overrides) := object.union(
	{
		"resource_type": "iam-user",
		"in_credential_report": true,
		"create_date": "2024-01-01T00:00:00Z",
		"password_enabled": false,
		"password_last_used": null,
		"password_last_changed": null,
		"access_keys": [key(1, {}), key(2, {})],
	},
	overrides,
)

test_iam_deny_stale_credentials_pass_no_credentials if {
	count(violation) == 0 with input as user({})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_pass_recent_password if {
	count(violation) == 0 with input as user({"password_enabled": true, "password_last_used": "2026-12-01T00:00:00Z"})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_fail_password if {
	violation[{"id": "stale_console_password", "remarks": "console password last active 2026-01-01T00:00:00Z"}] with input as user({"password_enabled": true, "password_last_used": "2026-01-01T00:00:00Z"})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_never_used_password_measured_from_change if {
	count(violation) == 0 with input as user({"password_enabled": true, "password_last_changed": "2026-12-01T00:00:00Z"})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_never_used_password_falls_back_to_create_date if {
	count(violation) == 1 with input as user({"password_enabled": true})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_boundary_password_at_limit_passes if {
	count(violation) == 0 with input as user({"password_enabled": true, "password_last_used": limit_edge})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_boundary_password_past_limit_fails if {
	count(violation) == 1 with input as user({"password_enabled": true, "password_last_used": just_past_limit})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_fail_access_key if {
	violation[{"id": "stale_access_key", "remarks": "access key 2 last active 2026-03-01T00:00:00Z"}] with input as user({"access_keys": [
		key(1, {"active": true, "last_used_date": "2026-12-06T00:00:00Z"}),
		key(2, {"active": true, "last_used_date": "2026-03-01T00:00:00Z"}),
	]})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_boundary_key_never_used_at_limit_passes if {
	count(violation) == 0 with input as user({"access_keys": [key(1, {"active": true, "last_rotated": limit_edge})]})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_boundary_key_never_used_past_limit_fails if {
	count(violation) == 1 with input as user({"access_keys": [key(1, {"active": true, "last_rotated": just_past_limit})]})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_inactive_key_ignored if {
	count(violation) == 0 with input as user({"access_keys": [key(1, {"active": false, "last_used_date": "2020-01-01T00:00:00Z"})]})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_active_key_without_dates_fails if {
	violation[{"id": "stale_access_key", "remarks": "access key 1 has no usage or rotation date"}] with input as user({"access_keys": [key(1, {"active": true})]})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}

test_iam_deny_stale_credentials_skip_not_in_report if {
	skip_reason with input as user({"in_credential_report": false})
	count(violation) == 0 with input as user({"in_credential_report": false, "password_enabled": true})
		with time.now_ns as now
		with data.max_credential_unused_days as 45 # regal ignore:unresolved-reference
}
