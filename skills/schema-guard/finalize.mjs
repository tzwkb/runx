import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const EVENT_TYPE = "schema_guard.version_recorded.v1";

function object(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value;
}

function nonEmptyString(value, label) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${label} is required`);
  }
  return value;
}

function equal(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`${label} does not match the generated registry event`);
  }
}

export function finalizePublishedVersion({ generated, appendResult, readbackResult } = {}) {
  const output = object(generated, "generated evaluation");
  const append = object(appendResult, "append result");
  const readback = object(readbackResult, "readback result");
  const compatibility = object(output.compatibility, "generated compatibility");
  const expected = object(output.storage_event, "generated storage event");

  for (const [field, label] of [
    ["event_type", "generated event type"],
    ["idempotency_key", "generated idempotency key"],
    ["schema_name", "generated schema name"],
    ["version", "generated schema version"],
    ["verdict_digest", "generated verdict digest"],
    ["event_digest", "generated event digest"],
  ]) {
    nonEmptyString(expected[field], label);
  }

  if (compatibility.compatible !== true) {
    throw new Error("generated compatibility verdict is not publishable");
  }
  if (!new Set(["committed", "idempotent_replay"]).has(append.status)) {
    throw new Error("append result was not committed");
  }
  const eventRef = nonEmptyString(append.event_ref, "append event reference");
  const provider = nonEmptyString(append.provider, "append provider");
  const providerEvidence = object(append.provider_evidence, "append provider evidence");
  equal(expected.event_type, EVENT_TYPE, "generated event type");
  equal(
    nonEmptyString(append.idempotency_key, "append idempotency key"),
    expected.idempotency_key,
    "append idempotency key",
  );
  if (readback.status !== "read" || !Array.isArray(readback.events)) {
    throw new Error("readback result did not return an event list");
  }

  const record = readback.events.find((entry) => entry?.event_ref === eventRef);
  if (!record) {
    throw new Error("readback does not contain the appended event reference");
  }
  nonEmptyString(record.event_type, "readback event type");
  nonEmptyString(record.idempotency_key, "readback idempotency key");
  equal(record.event_type, EVENT_TYPE, "readback event type");
  equal(record.event_type, expected.event_type, "readback event type");
  equal(record.idempotency_key, expected.idempotency_key, "readback idempotency key");

  const persisted = object(record.event, "readback event");
  equal(persisted.event_type, EVENT_TYPE, "persisted event type");
  equal(persisted.idempotency_key, expected.idempotency_key, "persisted idempotency key");
  equal(persisted.schema_name, expected.schema_name, "persisted schema identity");
  equal(persisted.version, expected.version, "persisted schema version");
  equal(persisted.verdict_digest, expected.verdict_digest, "persisted verdict digest");
  equal(persisted.verdict_digest, compatibility.verdict_digest, "persisted verdict digest");
  equal(expected.schema_name, compatibility.proposed_schema?.title, "generated schema identity");
  equal(expected.version, compatibility.proposed_schema?.version, "generated schema version");
  if (!isDeepStrictEqual(persisted, expected)) {
    throw new Error("persisted event does not match the generated registry event");
  }

  if (!Array.isArray(output.validation_results) || !Array.isArray(output.migration_notes)) {
    throw new Error("generated validation results and migration notes must be arrays");
  }
  object(output.source_read, "generated source read");

  return {
    source_read: output.source_read,
    compatibility,
    validation_results: output.validation_results,
    migration_notes: output.migration_notes,
    publish_result: {
      event_ref: eventRef,
      schema_name: expected.schema_name,
      version: expected.version,
      verdict_digest: expected.verdict_digest,
      append_status: append.status,
      provider,
      provider_evidence: providerEvidence,
      readback_verified: true,
    },
  };
}

function readInputs() {
  const raw = process.env.RUNX_INPUTS_PATH
    ? readFileSync(process.env.RUNX_INPUTS_PATH, "utf8")
    : process.env.RUNX_INPUTS_JSON;
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("RUNX_INPUTS_PATH or RUNX_INPUTS_JSON is required");
  }
  return object(JSON.parse(raw), "Runx inputs");
}

if (process.argv[1]
  && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(path.resolve(process.argv[1]))) {
  try {
    const inputs = readInputs();
    process.stdout.write(JSON.stringify(finalizePublishedVersion({
      generated: inputs.generated,
      appendResult: inputs.append_result,
      readbackResult: inputs.readback_result,
    })));
  } catch (error) {
    process.stdout.write(JSON.stringify({
      diagnostic: {
        code: "schema_guard_finalize_refused",
        message: typeof error?.message === "string" ? error.message : "Schema Guard finalization failed",
      },
    }));
    process.exitCode = 1;
  }
}
