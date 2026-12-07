package compliance_framework.iam_require_access_key_rotation

now := time.parse_rfc3339_ns("2026-12-07T00:00:00Z")

# 90 days before now.
limit_edge := "2026-09-08T00:00:00Z"

key(slot, overrides) := object.union({"slot": slot, "active": false, "last_rotated": null}, overrides)

user(keys) := {"resource_type": "iam-user", "in_credential_report": true, "access_keys": keys}

test_iam_require_access_key_rotation_pass if {
	count(violation) == 0 with input as user([key(1, {"active": true, "last_rotated": "2026-11-01T00:00:00Z"}), key(2, {})])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_fail if {
	violation[{"id": "access_key_not_rotated", "remarks": "access key 1 last rotated 2025-01-01T00:00:00Z"}] with input as user([key(1, {"active": true, "last_rotated": "2025-01-01T00:00:00Z"})])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_boundary_at_limit_passes if {
	count(violation) == 0 with input as user([key(1, {"active": true, "last_rotated": limit_edge})])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_boundary_past_limit_fails if {
	count(violation) == 1 with input as user([key(1, {"active": true, "last_rotated": "2026-09-07T23:59:59Z"})])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_inactive_old_key_ignored if {
	count(violation) == 0 with input as user([key(1, {"active": false, "last_rotated": "2020-01-01T00:00:00Z"})])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_fail_both_keys_separately if {
	count(violation) == 2 with input as user([
		key(1, {"active": true, "last_rotated": "2025-01-01T00:00:00Z"}),
		key(2, {"active": true, "last_rotated": null}),
	])
		with time.now_ns as now
		with data.max_access_key_age_days as 90 # regal ignore:unresolved-reference
}

test_iam_require_access_key_rotation_skip_not_in_report if {
	skip_reason with input as {"resource_type": "iam-user", "in_credential_report": false, "access_keys": []}
}
