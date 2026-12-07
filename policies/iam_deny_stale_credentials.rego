# METADATA
# title: IAM user credentials unused for longer than the limit must be disabled
# description: A console password or active access key that has not been used for more than max_credential_unused_days is flagged. A credential that has never been used is measured from when it was set or created.
# custom:
#   controls:
#     - ctrl-cc6-2-014
#     - ctrl-cc6-2-016
#     - ctrl-cc6-2-019
#     - ctrl-cc6-2-022
#   cis_aws_foundations_v3:
#     - "1.12"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_stale_credentials

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

ns_per_day := ((24 * 60) * 60) * 1000000000

skip_reason := "user is not in the IAM credential report yet" if {
	input.resource_type == "iam-user"
	input.in_credential_report == false
}

# last_activity is when the credential was last used or, if never used, when it was set.
last_activity(used, _) := used if is_string(used)

last_activity(used, fallback) := fallback if {
	not is_string(used)
	is_string(fallback)
}

older_than_limit(ts) if {
	limit_ns := data.max_credential_unused_days * ns_per_day # regal ignore:unresolved-reference
	time.now_ns() - time.parse_rfc3339_ns(ts) > limit_ns
}

password_fallback := object.get(input, "password_last_changed", null) if is_string(object.get(input, "password_last_changed", null))

password_fallback := input.create_date if not is_string(object.get(input, "password_last_changed", null))

violation[{"id": "stale_console_password", "remarks": sprintf("console password last active %s", [ts])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	input.password_enabled == true
	ts := last_activity(input.password_last_used, password_fallback)
	older_than_limit(ts)
}

violation[{"id": "stale_console_password", "remarks": "console password has no usage or creation date"}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	input.password_enabled == true
	not last_activity(input.password_last_used, password_fallback)
}

violation[{"id": "stale_access_key", "remarks": sprintf("access key %v last active %s", [key.slot, ts])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	some key in input.access_keys
	key.active == true
	ts := last_activity(key.last_used_date, key.last_rotated)
	older_than_limit(ts)
}

violation[{"id": "stale_access_key", "remarks": sprintf("access key %v has no usage or rotation date", [key.slot])}] if {
	input.resource_type == "iam-user"
	input.in_credential_report == true
	some key in input.access_keys
	key.active == true
	not last_activity(key.last_used_date, key.last_rotated)
}

title := "IAM user credentials unused for longer than the limit must be disabled"
description := "A console password or active access key that has not been used for more than max_credential_unused_days is flagged. A credential that has never been used is measured from when it was set or created."

risk_templates := [{
	"name": "Stale IAM user credentials",
	"title": "IAM user has credentials that are no longer used",
	"statement": "Unused credentials usually belong to people who have left or to retired automation. They remain valid, are rarely watched, and can be used by anyone who obtains them.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["stale_console_password", "stale_access_key"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-262",
			"title": "Not Using Password Aging",
			"url": "https://cwe.mitre.org/data/definitions/262.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1078.004",
			"title": "Valid Accounts: Cloud Accounts",
			"url": "https://attack.mitre.org/techniques/T1078/004/",
		},
	],
	"remediation": {
		"title": "Disable or remove unused credentials",
		"description": "Confirm with the owner whether the credential is still needed; deactivate unused access keys and remove unused console passwords, and remove the user if nothing is needed.",
		"tasks": [
			{"title": "Identify the user's owner from its tags or the joiners/leavers record"},
			{"title": "Deactivate stale access keys and delete them after a grace period"},
			{"title": "Delete the login profile for an unused console password"},
			{"title": "Delete the IAM user if it is no longer needed"},
		],
	},
}]
