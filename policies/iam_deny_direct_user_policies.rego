# METADATA
# title: IAM users must receive permissions through groups or roles, not direct policies
# description: Managed policies attached directly to a user and inline user policies make permissions hard to review. Users listed in direct_policy_exempt_users are exempt.
# custom:
#   controls:
#     - ctrl-cc6-2-010
#     - ctrl-cc6-3-001
#     - ctrl-cc6-3-002
#   cis_aws_foundations_v3:
#     - "1.15"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_direct_user_policies

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

exempt if input.user_name in data.direct_policy_exempt_users # regal ignore:unresolved-reference

violation[{"id": "direct_managed_policy_attachment", "remarks": sprintf("managed policy %s attached directly", [arn])}] if {
	input.resource_type == "iam-user"
	not exempt
	some arn in input.attached_policy_arns
}

violation[{"id": "inline_user_policy", "remarks": sprintf("inline policy %s", [name])}] if {
	input.resource_type == "iam-user"
	not exempt
	some name in input.inline_policy_names
}

title := "IAM users must receive permissions through groups or roles, not direct policies"
description := "Managed policies attached directly to a user and inline user policies make permissions hard to review. Users listed in direct_policy_exempt_users are exempt."

risk_templates := [{
	"name": "IAM user has directly assigned permissions",
	"title": "IAM user has permissions attached directly",
	"statement": "Permissions assigned to individual users bypass the role- or group-based access model, drift out of access reviews and tend to persist after a person changes role.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["direct_managed_policy_attachment", "inline_user_policy"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-269",
		"title": "Improper Privilege Management",
		"url": "https://cwe.mitre.org/data/definitions/269.html",
	}],
	"remediation": {
		"title": "Move the user's permissions to a group or role",
		"description": "Put the user in a group (or give them a role to assume) that carries the permissions, then detach the managed policies and delete the inline policies from the user.",
		"tasks": [
			{"title": "Create or choose a group or role that matches the user's job function"},
			{"title": "Add the user to the group, or grant them the role"},
			{"title": "Detach directly attached managed policies and delete inline policies"},
		],
	},
}]
