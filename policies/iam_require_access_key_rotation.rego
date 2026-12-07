# METADATA
# title: Active IAM user access keys must be rotated within the limit
# description: Every active access key must have been created or rotated within max_access_key_age_days. Older keys have had longer to leak and should be replaced.
# custom:
#   controls:
#     - ctrl-cc6-1-003
#     - ctrl-cc6-1-004
#   cis_aws_foundations_v3:
#     - "1.14"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_access_key_rotation

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

ns_per_day := ((24 * 60) * 60) * 1000000000

skip_reason := "user is not in the IAM credential report yet" if {
	input.resource_type == "iam-user"
	input.in_credential_report == false
}

violation[{"id": "access_key_not_rotated", "remarks": sprintf("access key %v last rotated %s", [key.slot, key.last_rotated])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	some key in input.access_keys
	key.active == true
	is_string(key.last_rotated)
	limit_ns := data.max_access_key_age_days * ns_per_day # regal ignore:unresolved-reference
	time.now_ns() - time.parse_rfc3339_ns(key.last_rotated) > limit_ns
}

violation[{"id": "access_key_not_rotated", "remarks": sprintf("access key %v has no rotation date", [key.slot])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	some key in input.access_keys
	key.active == true
	not is_string(key.last_rotated)
}

title := "Active IAM user access keys must be rotated within the limit"
description := "Every active access key must have been created or rotated within max_access_key_age_days. Older keys have had longer to leak and should be replaced."

risk_templates := [{
	"name": "IAM access key not rotated",
	"title": "IAM user access key is older than the rotation limit",
	"statement": "Long-lived access keys accumulate exposure in code, CI systems, laptops and logs. The longer a key lives, the more likely it has leaked, and a leaked key stays usable until it is rotated.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["access_key_not_rotated"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-324",
			"title": "Use of a Key Past its Expiration Date",
			"url": "https://cwe.mitre.org/data/definitions/324.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1552.001",
			"title": "Unsecured Credentials: Credentials In Files",
			"url": "https://attack.mitre.org/techniques/T1552/001/",
		},
	],
	"remediation": {
		"title": "Rotate the access key, or replace it with a role",
		"description": "Create a second key, move every consumer to it, deactivate and then delete the old key. Where possible replace the key entirely with an IAM role (OIDC for CI, instance or task roles for workloads).",
		"tasks": [
			{"title": "Create a new access key for the user"},
			{"title": "Update every consumer of the old key"},
			{"title": "Deactivate the old key, wait for errors, then delete it"},
			{"title": "Plan to replace the user's keys with an IAM role"},
		],
	},
}]
