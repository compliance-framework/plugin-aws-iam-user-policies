package compliance_framework.iam_deny_direct_user_policies

user(overrides) := object.union(
	{"resource_type": "iam-user", "user_name": "alice", "attached_policy_arns": [], "inline_policy_names": [], "group_names": ["devs"]},
	overrides,
)

test_iam_deny_direct_user_policies_pass if {
	count(violation) == 0 with input as user({})
		with data.direct_policy_exempt_users as [] # regal ignore:unresolved-reference
}

test_iam_deny_direct_user_policies_fail_managed if {
	violation[{"id": "direct_managed_policy_attachment", "remarks": "managed policy arn:aws:iam::aws:policy/AdministratorAccess attached directly"}] with input as user({"attached_policy_arns": ["arn:aws:iam::aws:policy/AdministratorAccess"]})
		with data.direct_policy_exempt_users as [] # regal ignore:unresolved-reference
}

test_iam_deny_direct_user_policies_fail_each_policy_counted if {
	count(violation) == 3 with input as user({"attached_policy_arns": ["arn:a", "arn:b"], "inline_policy_names": ["deploy"]})
		with data.direct_policy_exempt_users as [] # regal ignore:unresolved-reference
}

test_iam_deny_direct_user_policies_exempt_user_passes if {
	count(violation) == 0 with input as user({"inline_policy_names": ["deploy"]})
		with data.direct_policy_exempt_users as ["alice"] # regal ignore:unresolved-reference
}
