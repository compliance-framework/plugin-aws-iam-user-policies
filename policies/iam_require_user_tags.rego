# METADATA
# title: IAM users must carry the required ownership tags
# description: Every IAM user must have each tag in required_user_tags with a non-empty value, so that each identity can be traced to an accountable owner during access reviews and offboarding.
# custom:
#   controls:
#     - ctrl-cc6-2-006
#     - ctrl-cc6-2-025
#     - ctrl-cc6-3-013
#   schedule: "0 */6 * * *"

package compliance_framework.iam_require_user_tags

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

violation[{"id": "missing_user_tag", "remarks": sprintf("tag %s is missing or empty", [tag])}] if {
	input.resource_type == "iam-user"
	some tag in data.required_user_tags # regal ignore:unresolved-reference
	trim_space(object.get(object.get(input, "tags", {}), tag, "")) == ""
}

title := "IAM users must carry the required ownership tags"
description := "Every IAM user must have each tag in required_user_tags with a non-empty value, so that each identity can be traced to an accountable owner during access reviews and offboarding."

risk_templates := [{
	"name": "IAM user without ownership tags",
	"title": "IAM user is missing required ownership tags",
	"statement": "Users that cannot be traced to an owner are missed in access reviews and offboarding, so their access outlives the need for it.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["missing_user_tag"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-284",
		"title": "Improper Access Control",
		"url": "https://cwe.mitre.org/data/definitions/284.html",
	}],
	"remediation": {
		"title": "Tag the user with its owner",
		"description": "Add the required tags (for example Owner) to the IAM user, and enforce them on creation through infrastructure as code or an SCP condition on aws:RequestTag.",
		"tasks": [
			{"title": "Identify the accountable owner of the user"},
			{"title": "Add each required tag with a non-empty value"},
			{"title": "Require the tags at creation time in IaC or with an SCP"},
		],
	},
}]
