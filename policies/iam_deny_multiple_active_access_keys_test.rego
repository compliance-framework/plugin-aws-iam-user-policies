package compliance_framework.iam_deny_multiple_active_access_keys

user(n) := {"resource_type": "iam-user", "in_credential_report": true, "active_access_key_count": n}

test_iam_deny_multiple_active_access_keys_pass if {
	count(violation) == 0 with input as user(0)
		with data.max_active_access_keys as 1 # regal ignore:unresolved-reference
}

test_iam_deny_multiple_active_access_keys_boundary_at_limit_passes if {
	count(violation) == 0 with input as user(1)
		with data.max_active_access_keys as 1 # regal ignore:unresolved-reference
}

test_iam_deny_multiple_active_access_keys_boundary_over_limit_fails if {
	violation[{"id": "too_many_active_access_keys", "remarks": "2 active access keys, at most 1 allowed"}] with input as user(2)
		with data.max_active_access_keys as 1 # regal ignore:unresolved-reference
}

test_iam_deny_multiple_active_access_keys_respects_data if {
	count(violation) == 0 with input as user(2)
		with data.max_active_access_keys as 2 # regal ignore:unresolved-reference
}

test_iam_deny_multiple_active_access_keys_skip_not_in_report if {
	skip_reason with input as {"resource_type": "iam-user", "in_credential_report": false, "active_access_key_count": 0}
}
