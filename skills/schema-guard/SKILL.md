---
name: schema-guard
description: Evaluate a proposed JSON Schema against an immutable current source, refuse unsupported or breaking changes, and record compatible versions through a data-source registry.
runx:
  category: governance
---

# Schema Guard

Evaluate one proposed JSON Schema against an immutable current version. A compatible
verdict is appended to the configured schema-version registry, read back, and then
finalized only when the persisted event exactly matches the generated verdict.

## Supported Schema Surface

Supported dialects are JSON Schema Draft-07 and Draft 2020-12. The accepted
keywords are `$schema`, `$id`, `$anchor`, `$ref`, `$comment`, `title`,
`description`, `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`,
`contentEncoding`, `contentMediaType`, `version`, `definitions`, `$defs`, `type`,
`properties`, `required`, `additionalProperties`, `items`, `minItems`,
`maxItems`, `uniqueItems`, `enum`, `const`, numeric bounds, `multipleOf`, string
length bounds, `pattern`, and `format`, plus `x-` extension keys. Local `$ref`
values may target `#/definitions/...` or `#/$defs/...` only and cannot be
recursive or have sibling keywords.

The skill refuses unsupported applicators and conditional keywords, including
`allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`, `else`,
`unevaluatedProperties`, `unevaluatedItems`, `contains`, `propertyNames`,
`patternProperties`, dependency keywords, and `prefixItems`. It also refuses
formats that it cannot validate soundly.

## Inputs And Outputs

`evaluate-and-record` requires `source_handle`, `proposed_schema`,
`sample_payloads`, `compatibility_policy`, and `data_source_ref`. `store_id` is
optional and exists only for deterministic local harness stores.

The output contains typed `source_read`, `compatibility`, `validation_results`,
`migration_notes`, and `publish_result`. `publish_result.readback_verified` is
true only after the committed event is found in readback with the generated
event type, idempotency key, schema identity, version, and verdict digest.

## Source And Compatibility Rules

The current source must be immutable: an HTTPS GitHub Contents or raw GitHub URL
pinned to a commit SHA, or a registry-retained `fixture://` handle carrying one
exact SHA-256 digest. Mutable branches, arbitrary HTTPS hosts, credential-bearing
URLs, oversized sources, and digest mismatches are refused.

Compatibility is directional: every current-valid supplied sample must validate
under the proposal, and the evaluator detects removals, required-field changes,
type or enum narrowing, tighter bounds, array restrictions, and narrowing of
additional properties. Policy controls whether breaking changes are permitted
and the required SemVer transition. A refusal ends at `evaluate`; it never
executes `append`.

## Registry Effect

The only storage effect is `data.source` `append_event` into the
`schema_versions` resource. The graph then reads that stream and finalizes only
the exact generated event. Bind `data_source_ref` through operator configuration;
do not put raw database URLs, credentials, SQL, or provider branches in this
skill. `store_id` selects the bundled local JSON adapter for deterministic
harness runs; omit it for a durable provider binding.

## Commands

```bash
runx skill inspect ./skills/schema-guard --json
runx harness ./skills/schema-guard --json
runx skill ./skills/schema-guard evaluate-and-record --json \
  -i source_handle='https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/schema.json' \
  --input-json proposed_schema='{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Example","version":"1.1.0","type":"object","properties":{"id":{"type":"string"}},"required":["id"]}' \
  --input-json sample_payloads='[{"id":"example-1"}]' \
  --input-json compatibility_policy='{"breaking_allowed":false,"required_fields":["/id"],"versioning_rule":"semver_minor_for_additive"}' \
  -i data_source_ref=local://schema-guard/example
```

Use the first command to inspect the profile, the second to verify the sealed
compatible case and the two pre-append refusals, and the third to run one
operator-bound schema transition.
