# plugin-aws-iam-user-policies

OPA policy bundle for [plugin-aws-iam](https://github.com/compliance-framework/plugin-aws-iam). Per-user AWS IAM checks: MFA, credential hygiene, direct permissions and ownership tags. Evaluated against each `iam-user` subject.

The plugin runs this bundle against the right subjects because its name contains `iam-user-policies`.

## Policies

| Policy | Checks that | SOC 2 controls | CIS AWS v3 |
|--------|-------------|----------------|------------|
| `iam_deny_direct_user_policies` | IAM users must receive permissions through groups or roles, not direct policies | ctrl-cc6-2-010, ctrl-cc6-3-001, ctrl-cc6-3-002 | 1.15 |
| `iam_deny_multiple_active_access_keys` | IAM users must not have more active access keys than allowed | ctrl-cc6-1-003, ctrl-cc6-2-008 | 1.13 |
| `iam_deny_stale_credentials` | IAM user credentials unused for longer than the limit must be disabled | ctrl-cc6-2-014, ctrl-cc6-2-016, ctrl-cc6-2-019, ctrl-cc6-2-022 | 1.12 |
| `iam_require_access_key_rotation` | Active IAM user access keys must be rotated within the limit | ctrl-cc6-1-003, ctrl-cc6-1-004 | 1.14 |
| `iam_require_console_user_mfa` | IAM users with a console password must have MFA enabled | ctrl-cc6-1-004, ctrl-cc6-1-005 | 1.10 |
| `iam_require_user_tags` | IAM users must carry the required ownership tags | ctrl-cc6-2-006, ctrl-cc6-2-025, ctrl-cc6-3-013 | - |

The full mapping, with the input fields each policy reads, is in plugin-aws-iam's `docs/control-mapping.md`.

## data.json reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `max_credential_unused_days` | `number` | `45` | Passwords and active keys unused for longer are stale; never-used credentials are measured from when they were set |
| `max_access_key_age_days` | `number` | `90` | Active keys must have been created or rotated within this many days |
| `max_active_access_keys` | `number` | `1` | Most active access keys one user may hold |
| `direct_policy_exempt_users` | `string[]` | `[]` | User names allowed directly attached or inline policies |
| `required_user_tags` | `string[]` | `["Owner"]` | Tag keys every user must carry with a non-empty value |

The CCF agent does not read `data.json` from OCI bundles: copy every key into the agent's `policy_data` (see plugin-aws-iam's `examples/agent-config.yaml`).

## Development

```sh
make test       # opa test policies
make validate   # opa check policies
make build      # dist/bundle.tar.gz
```

CI also runs `opa fmt`, `opa check --strict` and Regal.

## Adding a policy

1. Add `policies/iam_<check>.rego` with package `compliance_framework.iam_<check>`, a `# METADATA` block whose `custom.controls` lists at least one control ID, `title`, `description` and `risk_templates` whose `violation_ids` match the rule's `id`s.
2. Guard every rule with `input.resource_type == "iam-user"`, and write negations as `not input.x == value` so a missing field is a violation.
3. Read every threshold from `data` and add its default to `policies/data.json`.
4. Add `policies/iam_<check>_test.rego` with a passing test, a failing test and boundary tests for each threshold. Pin the clock with `with time.now_ns as ...` for date checks.
