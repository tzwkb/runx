import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  evaluateCompatibility,
  fetchSchemaSource,
  normalizeSchema,
} from "./runtime/run.mjs";

const skillRoot = path.dirname(fileURLToPath(import.meta.url));

function readInputs() {
  const raw = process.env.RUNX_INPUTS_PATH
    ? readFileSync(process.env.RUNX_INPUTS_PATH, "utf8")
    : process.env.RUNX_INPUTS_JSON;
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("RUNX_INPUTS_PATH or RUNX_INPUTS_JSON is required");
  }
  const inputs = JSON.parse(raw);
  if (!inputs || typeof inputs !== "object" || Array.isArray(inputs)) {
    throw new Error("Runx inputs must be a JSON object");
  }
  return inputs;
}

function publicSourceRead(sourceRead, dialect) {
  const { content: _content, ...evidence } = sourceRead;
  return { ...evidence, dialect };
}

function safeMessage(error) {
  const fallback = "Schema Guard failed without a safe diagnostic";
  if (typeof error?.message !== "string") return fallback;
  return error.message
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/giu, "$1[redacted]@")
    .replace(/\b(Bearer|token|password|secret)\s*[=:]\s*[^\s,;]+/giu, "$1=[redacted]");
}

function diagnosticFor(error, sourceRead) {
  const refused = error?.name === "SchemaGuardRefusal";
  const packet = error?.packet && typeof error.packet === "object"
    ? {
        ...(sourceRead ? { source_read: sourceRead } : {}),
        ...error.packet,
      }
    : undefined;
  return {
    diagnostic: {
      code: refused ? "schema_guard_refused" : "schema_guard_error",
      message: safeMessage(error),
      ...(packet ? { evaluation_result: packet } : {}),
    },
  };
}

async function main() {
  let sourceRead;
  try {
    const inputs = readInputs();
    const fetched = await fetchSchemaSource(inputs.source_handle, {
      fixtureRoot: path.join(skillRoot, "harness-fixtures"),
    });
    let currentSchema;
    try {
      currentSchema = JSON.parse(fetched.content);
    } catch {
      throw new Error("current schema source is not valid JSON");
    }
    const dialect = normalizeSchema(currentSchema, "current").dialect;
    sourceRead = publicSourceRead(fetched, dialect);
    const evaluation = evaluateCompatibility({
      currentSchema,
      proposedSchema: inputs.proposed_schema,
      samplePayloads: inputs.sample_payloads,
      policy: inputs.compatibility_policy,
    });
    process.stdout.write(JSON.stringify({
      evaluation_result: {
        source_read: sourceRead,
        ...evaluation,
      },
    }));
  } catch (error) {
    const diagnostic = diagnosticFor(error, sourceRead);
    process.stdout.write(JSON.stringify({
      ...(diagnostic.diagnostic.evaluation_result
        ? { evaluation_result: diagnostic.diagnostic.evaluation_result }
        : {}),
      ...diagnostic,
    }));
    process.exitCode = 1;
  }
}

await main();
