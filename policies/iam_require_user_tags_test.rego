package compliance_framework.iam_require_user_tags

test_iam_require_user_tags_pass if {
	count(violation) == 0 with input as {"resource_type": "iam-user", "tags": {"Owner": "platform"}}
		with data.required_user_tags as ["Owner"] # regal ignore:unresolved-reference
}

test_iam_require_user_tags_fail_missing if {
	violation[{"id": "missing_user_tag", "remarks": "tag Owner is missing or empty"}] with input as {"resource_type": "iam-user", "tags": {}}
		with data.required_user_tags as ["Owner"] # regal ignore:unresolved-reference
}

test_iam_require_user_tags_fail_empty_value if {
	count(violation) == 1 with input as {"resource_type": "iam-user", "tags": {"Owner": "  "}}
		with data.required_user_tags as ["Owner"] # regal ignore:unresolved-reference
}

test_iam_require_user_tags_fail_each_tag_counted if {
	count(violation) == 2 with input as {"resource_type": "iam-user"}
		with data.required_user_tags as ["Owner", "CostCentre"] # regal ignore:unresolved-reference
}
