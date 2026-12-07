# METADATA
# title: IAM users must not have more active access keys than allowed
# description: An IAM user may have at most max_active_access_keys active access keys. Two active keys outside a rotation are usually a key that was never retired.
# custom:
#   controls:
#     - ctrl-cc6-1-003
#     - ctrl-cc6-2-008
#   cis_aws_foundations_v3:
#     - "1.13"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_multiple_active_access_keys

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

skip_reason := "user is not in the IAM credential report yet" if {
	input.resource_type == "iam-user"
	input.in_credential_report == false
}

violation[{"id": "too_many_active_access_keys", "remarks": sprintf("%v active access keys, at most %v allowed", [got, allowed])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	got := input.active_access_key_count
	allowed := data.max_active_access_keys # regal ignore:unresolved-reference
	got > allowed
}

title := "IAM users must not have more active access keys than allowed"
description := "An IAM user may have at most max_active_access_keys active access keys. Two active keys outside a rotation are usually a key that was never retired."

risk_templates := [{
	"name": "IAM user has multiple active access keys",
	"title": "IAM user has more active access keys than allowed",
	"statement": "Extra active keys double the credentials that can leak for one identity, and usually mean an old key was left active after a rotation.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["too_many_active_access_keys"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1391",
		"title": "Use of Weak Credentials",
		"url": "https://cwe.mitre.org/data/definitions/1391.html",
	}],
	"remediation": {
		"title": "Deactivate the unneeded access key",
		"description": "Find which key is still in use from its last-used date, move any consumers to it, and deactivate then delete the other.",
		"tasks": [
			{"title": "Compare the last-used date and service of each key"},
			{"title": "Deactivate the key that is not needed"},
			{"title": "Delete it once nothing has failed"},
		],
	},
}]
