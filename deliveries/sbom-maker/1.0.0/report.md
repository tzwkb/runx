# SBOM Maker 1.0.0 Delivery Report

## Package

- Skill: `sbom-maker`
- Publisher: `tzwkb`
- Registry ref: `tzwkb/sbom-maker@1.0.0`
- Registry digest: `sha256:9b803f963123d5d9ebdaf7c6cfa976f8f6e6d06ca4344a60d4099b417faf49eb`
- Public page: https://runx.ai/x/tzwkb/sbom-maker@1.0.0
- Public PR: https://github.com/runxhq/runx/pull/338
- Source revision: `14250a1c856f71db94a0364d5ad99df1c91c22b4`
- Source URL: https://github.com/tzwkb/runx/tree/14250a1c856f71db94a0364d5ad99df1c91c22b4/skills/sbom-maker

## Provenance

- The PR head, source URL, raw `X.yaml`, raw `SKILL.md`, and published package all describe version `1.0.0` at source revision `14250a1c856f71db94a0364d5ad99df1c91c22b4`.
- The evidence commit is a direct child of that source revision and adds only `deliveries/sbom-maker/1.0.0/**`.
- The PR is additive against current `runxhq/runx` main. It does not delete or rewrite other skills.
- `runx --version` returned `runx-cli 0.7.1`; that binary was used for publish, readback, install, harness, dogfood, and verify.

## Publish And Install

- Login: `runx login --provider github --for publish --from-gh --json`.
- Publish: `runx registry publish ./skills/sbom-maker/SKILL.md --registry https://api.runx.ai --version 1.0.0 --profile ./skills/sbom-maker/X.yaml --json`.
- Registry readback: `runx registry read tzwkb/sbom-maker@1.0.0 --registry https://api.runx.ai --json` resolved owner `tzwkb`, version `1.0.0`, the registry digest, profile digest, and both runners.
- Clean install: `runx add tzwkb/sbom-maker@1.0.0 --registry https://api.runx.ai --json` succeeded in a fresh temporary directory with `source=remote` and `status=installed`.
- The installed package contains the runtime module, both harness fixtures, and the local and SQLite data adapters required to execute without a private catalog.

## Harness

- Local source harness: `runx harness ./skills/sbom-maker --json` passed 2/2 with zero assertion errors.
- Registry-downloaded package harness passed 2/2 with zero assertion errors after publish.
- `supported-source-stored` sealed after generating an SBOM, appending it, reading it back, and finalizing typed outputs.
- `malformed-source-refused` refused with `lockfile has no dependency map with pinned components`; it emitted no SBOM and never reached append.
- A regression test stages only sidecars retained by Runx registry publishing and executes the supported fixture from that reduced package. Unit tests pass 14/14.

## Real Dogfood

- The post-publish run invoked `tzwkb/sbom-maker@1.0.0` from `https://api.runx.ai`, not the source directory.
- Runtime input was the real Microsoft `vscode-extension-samples` LSP server lockfile pinned to commit `3d8442b16c7f353779e266f16295703b2b4a6dcc`.
- The source read returned HTTP 200, decoded 3,777 bytes, recorded blob SHA `2ca80d8223b43e1cdd051b6165ab60b5e1eaad9a`, and recorded content digest `sha256:49b4eb93a6e2a7fbc0d48fb832843895785d2c3da04988397375e1e3e28ec62b`.
- Output format is CycloneDX 1.5 for `lsp-sample-server@1.0.0`.
- The SBOM contains five pinned components. Every component includes name, version, license value, and its exact `packages["node_modules/..."]` evidence location.
- All five source entries omit license fields, so the skill reports `UNKNOWN=5` and emits five explicit review findings instead of inventing licenses.
- The same run appended `software_boms:lsp-sample-server@1.0.0:1` through `data.sqlite` and then read the exact event back.
- `stored_artifact_ref.readback_verified=true`, `append_status=committed`, and `storage_class=sqlite` prove the SBOM is an addressable consumed artifact rather than printed output only.
- The complete captured structured output is in `dogfood-captured-output.json`.

## Receipt Verification

- Dogfood receipt: `runx:receipt:sha256:6ed361322d72fef67313f14cb4fefbca327a51f9ac3dc657a63559d633b8a778`.
- The receipt issuer is type `ci`, key id `tzwkb-sbom-maker-dogfood-v1`, with a real Base64 Ed25519 signature.
- `runx verify --receipt dogfood-receipt.json --json` returned `valid=true`, `signature.mode=production`, `signature.status=valid`, valid digest and content address, and no findings.
- `receipt-verification-key.json` contains only the public verification key. The ephemeral private seed was deleted and is not in any artifact.
- The hosted receipt-notary request returned HTTP 502 after a receipt-purpose login. `notary-response.json` records that external failure; this report does not claim successful notarization.

## New User Flow

- Install: `runx add tzwkb/sbom-maker@1.0.0 --registry https://api.runx.ai`.
- Run: `runx skill tzwkb/sbom-maker@1.0.0 --registry https://api.runx.ai --json --skip-operator-context -i source_handle=<immutable-github-file-url> -i lockfile_type=package-lock -i data_source_ref=local://sbom-maker/<name> -R ./receipts`.
- Verify this delivery: set `RUNX_RECEIPT_VERIFY_KID` and `RUNX_RECEIPT_VERIFY_ED25519_PUBLIC_KEY_BASE64` from `receipt-verification-key.json`, then run `runx verify --receipt dogfood-receipt.json --json`.
- Operator value: a security reviewer gets a reproducible SBOM, grounded dependency evidence, explicit license uncertainty, and a durable project-version artifact that a later run can read.
