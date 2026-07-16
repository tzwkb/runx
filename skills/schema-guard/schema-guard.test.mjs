import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { finalizePublishedVersion } from "./finalize.mjs";
import {
  evaluateCompatibility,
  fetchSchemaSource,
  normalizeSchema,
  normalizeSourceHandle,
} from "./runtime/run.mjs";

const draft7Schema = {
  $schema: "http://json-schema.org/draft-07/schema#",
  title: "Invoice",
  version: "1.2.3",
  definitions: {
    money: { type: "number" },
  },
};

const draft2020Schema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "Invoice",
  version: "2.0.0-rc.1+build.5",
  $defs: {
    identifier: { type: "string" },
  },
};

function sha256(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function response(status, body, headers = {}) {
  const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get(name) {
        const entry = Object.entries(headers)
          .find(([key]) => key.toLowerCase() === name.toLowerCase());
        return entry ? String(entry[1]) : null;
      },
    },
    body: (async function* stream() {
      yield bytes;
    }()),
  };
}

function fixtureHandle(name, content) {
  return `fixture://${name}?sha256=${sha256(content).slice("sha256:".length)}`;
}

test("accepts a pinned GitHub contents source", () => {
  const source = normalizeSourceHandle(
    "https://api.github.com/repos/acme/contracts/contents/invoice.schema.json?ref=0123456789abcdef",
  );

  assert.equal(source.kind, "github_contents");
  assert.equal(source.commit, "0123456789abcdef");
});

test("accepts a pinned GitHub raw source", () => {
  const source = normalizeSourceHandle(
    "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
  );

  assert.equal(source.kind, "github_raw");
  assert.equal(source.commit, "0123456789abcdef");
});

test("refuses an unpinned or unsupported source", () => {
  assert.throws(
    () => normalizeSourceHandle("https://raw.githubusercontent.com/acme/contracts/main/invoice.json"),
    /immutable commit/,
  );
  assert.throws(
    () => normalizeSourceHandle("http://api.github.com/repos/acme/contracts/contents/invoice.json?ref=0123456789abcdef"),
    /HTTPS/,
  );
  assert.throws(
    () => normalizeSourceHandle("https://example.test/invoice.json"),
    /unsupported schema source/,
  );
});

test("refuses credential-bearing GitHub HTTPS sources without leaking credentials", () => {
  for (const handle of [
    "https://user:secret@api.github.com/repos/acme/contracts/contents/invoice.json?ref=0123456789abcdef",
    "https://user:secret@raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.json",
  ]) {
    assert.throws(
      () => normalizeSourceHandle(handle),
      (error) => /credentials/.test(error.message) && !error.message.includes("secret"),
    );
  }
});

test("reads and decodes a pinned GitHub contents response", async () => {
  const content = JSON.stringify(draft7Schema);
  const handle = "https://api.github.com/repos/acme/contracts/contents/invoice.schema.json?ref=0123456789abcdef";
  const result = await fetchSchemaSource(handle, {
    fetch: async () => response(200, JSON.stringify({
      encoding: "base64",
      content: Buffer.from(content).toString("base64"),
      sha: "f".repeat(40),
      html_url: "https://github.com/acme/contracts/blob/0123456789abcdef/invoice.schema.json",
    })),
    now: () => new Date("2026-07-15T12:00:00.000Z"),
  });

  assert.deepEqual(result, {
    source_handle: handle,
    final_url: handle,
    source_kind: "github_contents",
    status: 200,
    fetched_at: "2026-07-15T12:00:00.000Z",
    bytes: Buffer.byteLength(content),
    content_digest: sha256(content),
    content,
    blob_sha: "f".repeat(40),
    repository_file_url: "https://github.com/acme/contracts/blob/0123456789abcdef/invoice.schema.json",
  });
});

test("adds a finite AbortSignal to HTTPS source requests", async () => {
  let signal;
  const content = JSON.stringify(draft7Schema);

  await fetchSchemaSource(
    "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
    {
      fetch: async (_url, options) => {
        signal = options.signal;
        return response(200, content);
      },
    },
  );

  assert.ok(signal instanceof AbortSignal);
  assert.equal(signal.aborted, false);
});

test("retries transient immutable source failures at most three times", async () => {
  let calls = 0;
  const content = JSON.stringify(draft7Schema);
  const result = await fetchSchemaSource(
    "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
    {
      fetch: async () => {
        calls += 1;
        if (calls < 4) {
          return response(503, "temporarily unavailable");
        }
        return response(200, content);
      },
      sleep: async () => {},
    },
  );

  assert.equal(calls, 4);
  assert.equal(result.content, content);
});

test("retries a response-body transport failure and succeeds on the second fetch", async () => {
  let calls = 0;
  const content = JSON.stringify(draft7Schema);
  const result = await fetchSchemaSource(
    "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
    {
      fetch: async () => {
        calls += 1;
        if (calls === 1) {
          return {
            ok: true,
            status: 200,
            headers: { get: () => null },
            body: (async function* failedStream() {
              throw new Error("transport closed while reading response body");
            }()),
          };
        }
        return response(200, content);
      },
      sleep: async () => {},
    },
  );

  assert.equal(calls, 2);
  assert.equal(result.content, content);
});

test("refuses source bodies above the five MiB limit", async () => {
  const oversized = "x".repeat((5 * 1024 * 1024) + 1);
  let calls = 0;

  await assert.rejects(
    fetchSchemaSource(
      "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
      {
        fetch: async () => {
          calls += 1;
          return response(200, oversized);
        },
        sleep: async () => {},
      },
    ),
    /5 MiB/,
  );
  assert.equal(calls, 1);
});

test("does not retry an invalid GitHub Contents response", async () => {
  let calls = 0;

  await assert.rejects(
    fetchSchemaSource(
      "https://api.github.com/repos/acme/contracts/contents/invoice.schema.json?ref=0123456789abcdef",
      {
        fetch: async () => {
          calls += 1;
          return response(200, "not JSON");
        },
        sleep: async () => {},
      },
    ),
    /not JSON/,
  );
  assert.equal(calls, 1);
});

test("does not retry a non-transient HTTP response", async () => {
  let calls = 0;

  await assert.rejects(
    fetchSchemaSource(
      "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
      {
        fetch: async () => {
          calls += 1;
          return response(404, "not found");
        },
        sleep: async () => {},
      },
    ),
    /HTTP 404/,
  );
  assert.equal(calls, 1);
});

test("stops an oversized streaming raw response before buffering it", async () => {
  const oversized = Buffer.alloc((5 * 1024 * 1024) + 1, "x");

  await assert.rejects(
    fetchSchemaSource(
      "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
      { fetch: async () => response(200, oversized) },
    ),
    /5 MiB/,
  );
});

test("refuses declared oversized HTTP bodies before reading the stream", async () => {
  await assert.rejects(
    fetchSchemaSource(
      "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
      {
        fetch: async () => response(200, "{}", {
          "content-length": (5 * 1024 * 1024) + 1,
        }),
      },
    ),
    /5 MiB/,
  );
});

test("refuses non-streaming HTTP responses without calling text", async () => {
  let textCalled = false;
  let calls = 0;

  await assert.rejects(
    fetchSchemaSource(
      "https://raw.githubusercontent.com/acme/contracts/0123456789abcdef/invoice.schema.json",
      {
        fetch: async () => {
          calls += 1;
          return {
            ok: true,
            status: 200,
            async text() {
              textCalled = true;
              return "{}";
            },
          };
        },
      },
    ),
    /async body stream/,
  );
  assert.equal(textCalled, false);
  assert.equal(calls, 1);
});

test("requires fixture handles to include an expected SHA-256 digest", () => {
  const content = JSON.stringify(draft2020Schema);
  const handle = fixtureHandle("current.schema.json", content);
  const source = normalizeSourceHandle(handle);

  assert.equal(source.expected_content_digest, sha256(content));
  assert.throws(
    () => normalizeSourceHandle("fixture://current.schema.json"),
    /SHA-256 digest/,
  );
});

test("reads fixture content from a registry-retained manifest sidecar", async () => {
  const fixtureRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-"));
  const content = JSON.stringify(draft2020Schema);
  const fixtureDir = path.join(fixtureRoot, "current.schema.json");

  try {
    mkdirSync(fixtureDir, { recursive: true });
    writeFileSync(path.join(fixtureDir, "manifest.json"), JSON.stringify({ content }));

    const handle = fixtureHandle("current.schema.json", content);
    const result = await fetchSchemaSource(handle, {
      fixtureRoot,
      now: () => new Date("2026-07-15T12:00:00.000Z"),
    });

    assert.deepEqual(result, {
      source_handle: handle,
      final_url: `${handle.replace("?", "/manifest.json?")}`,
      source_kind: "fixture",
      status: 200,
      fetched_at: "2026-07-15T12:00:00.000Z",
      bytes: Buffer.byteLength(content),
      content_digest: sha256(content),
      content,
    });
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true });
  }
});

test("refuses fixture content that does not match the handle digest", async () => {
  const fixtureRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-"));
  const fixtureDir = path.join(fixtureRoot, "current.schema.json");

  try {
    mkdirSync(fixtureDir, { recursive: true });
    writeFileSync(path.join(fixtureDir, "manifest.json"), JSON.stringify({ content: "actual" }));

    await assert.rejects(
      fetchSchemaSource(fixtureHandle("current.schema.json", "expected"), { fixtureRoot }),
      /digest mismatch/,
    );
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true });
  }
});

test("refuses oversized fixture manifests before buffering", async () => {
  const fixtureRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-"));
  const fixtureDir = path.join(fixtureRoot, "current.schema.json");

  try {
    mkdirSync(fixtureDir, { recursive: true });
    writeFileSync(path.join(fixtureDir, "manifest.json"), Buffer.alloc((8 * 1024 * 1024) + 1));

    await assert.rejects(
      fetchSchemaSource(fixtureHandle("current.schema.json", "expected"), { fixtureRoot }),
      /fixture manifest exceeds/,
    );
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true });
  }
});

test("refuses fixture manifest symlinks that escape fixtureRoot", async () => {
  const fixtureRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-root-"));
  const outsideRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-outside-"));
  const content = JSON.stringify(draft7Schema);

  try {
    writeFileSync(path.join(outsideRoot, "manifest.json"), JSON.stringify({ content }));
    symlinkSync(
      outsideRoot,
      path.join(fixtureRoot, "escaped.schema.json"),
      process.platform === "win32" ? "junction" : "dir",
    );

    await assert.rejects(
      fetchSchemaSource(fixtureHandle("escaped.schema.json", content), { fixtureRoot }),
      /escapes fixtureRoot/,
    );
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true });
    rmSync(outsideRoot, { recursive: true, force: true });
  }
});

test("normalizes draft-07 and 2020-12 schemas", () => {
  assert.equal(normalizeSchema(draft7Schema, "current").dialect, "draft-07");
  assert.equal(normalizeSchema(draft2020Schema, "proposed").dialect, "2020-12");
});

test("parses strict semantic versions and resolves local definitions", () => {
  const normalized = normalizeSchema(draft7Schema, "current");

  assert.deepEqual(normalized.version_parts, {
    major: 1,
    minor: 2,
    patch: 3,
    prerelease: [],
    build: [],
  });
  assert.deepEqual(normalized.resolveRef("#/definitions/money"), { type: "number" });
  assert.throws(
    () => normalizeSchema({ ...draft7Schema, version: "1.2" }, "current"),
    /valid semantic version/,
  );
});

test("refuses unsupported dialects and non-local references", () => {
  assert.throws(
    () => normalizeSchema({ ...draft7Schema, $schema: "https://json-schema.org/draft/2019-09/schema" }, "current"),
    /unsupported JSON Schema dialect/,
  );
  assert.throws(
    () => normalizeSchema({ ...draft7Schema, $ref: "https://example.test/schema.json" }, "current"),
    /local JSON Pointer/,
  );
  assert.throws(
    () => normalizeSchema(draft2020Schema, ""),
    /label/,
  );
});

test("normalization rejects dangling local references", () => {
  assert.throws(
    () => normalizeSchema({
      ...draft7Schema,
      properties: { amount: { $ref: "#/definitions/missing" } },
    }, "current"),
    /does not resolve/,
  );
});

test("normalization refuses dynamic and recursive references", () => {
  assert.throws(
    () => normalizeSchema({ ...draft2020Schema, $dynamicRef: "#identifier" }, "proposed"),
    /unsupported schema keyword.*\$dynamicRef/,
  );
  assert.throws(
    () => normalizeSchema({ ...draft7Schema, $recursiveRef: "#" }, "current"),
    /unsupported schema keyword.*\$recursiveRef/,
  );
});

const compatibilityPolicy = {
  breaking_allowed: false,
  required_fields: ["/id"],
  versioning_rule: "semver_minor_for_additive",
};

const currentCompatibilitySchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "Customer record",
  version: "1.2.0",
  type: "object",
  properties: {
    customer: {
      type: "object",
      properties: {
        email: { type: "string" },
      },
      required: ["email"],
      additionalProperties: false,
    },
    count: { type: "number" },
    id: { type: "string", minLength: 1 },
    status: { type: "string", enum: ["active", "paused", "retired"] },
    tags: { type: "array", items: { type: "string" }, maxItems: 3 },
  },
  required: ["id", "customer", "count", "status"],
  additionalProperties: false,
};

const additiveInput = {
  currentSchema: currentCompatibilitySchema,
  proposedSchema: {
    ...currentCompatibilitySchema,
    version: "1.3.0",
    properties: {
      ...currentCompatibilitySchema.properties,
      nickname: { type: "string", maxLength: 32 },
    },
  },
  samplePayloads: [{
    id: "cust-1",
    customer: { email: "owner@example.test" },
    count: 3,
    status: "active",
    tags: ["priority"],
  }],
  policy: compatibilityPolicy,
};

const breakingInput = {
  currentSchema: currentCompatibilitySchema,
  proposedSchema: {
    ...currentCompatibilitySchema,
    version: "2.0.0",
    properties: {
      customer: {
        ...currentCompatibilitySchema.properties.customer,
        properties: {},
        required: [],
      },
      count: { type: "integer" },
      id: currentCompatibilitySchema.properties.id,
      status: { type: "string", enum: ["active", "paused"] },
      tags: currentCompatibilitySchema.properties.tags,
    },
  },
  samplePayloads: additiveInput.samplePayloads,
  policy: {
    ...compatibilityPolicy,
    versioning_rule: "semver_major_for_breaking",
  },
};

const unsupportedInput = {
  ...additiveInput,
  proposedSchema: {
    ...additiveInput.proposedSchema,
    properties: {
      ...additiveInput.proposedSchema.properties,
      status: {
        oneOf: [{ const: "active" }, { const: "paused" }],
      },
    },
  },
};

test("records an additive optional property as compatible", () => {
  const result = evaluateCompatibility(additiveInput);

  assert.equal(result.compatibility.compatible, true);
  assert.equal(result.compatibility.breaking_changes.length, 0);
  assert.deepEqual(result.migration_notes, [{
    field_path: "/nickname",
    kind: "optional_property_added",
    message: "Optional property added: /nickname",
  }]);
  assert.equal(result.storage_event.event_digest.startsWith("sha256:"), true);
  assert.equal(result.stored_version_ref, null);
});

test("identifies nested removal, type narrowing, and enum narrowing", () => {
  assert.throws(() => evaluateCompatibility(breakingInput), (error) => {
    assert.equal(error.name, "SchemaGuardRefusal");
    assert.deepEqual(error.packet.compatibility.breaking_changes.map((change) => change.policy_rule), [
      "property_removed",
      "type_narrowed",
      "enum_narrowed",
    ]);
    assert.deepEqual(error.packet.compatibility.breaking_changes.map((change) => change.field_path), [
      "/customer/email",
      "/count",
      "/status",
    ]);
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("refuses unsupported oneOf instead of guessing", () => {
  assert.throws(() => evaluateCompatibility(unsupportedInput), (error) => {
    assert.match(error.message, /unsupported schema keyword.*oneOf/);
    assert.equal(error.packet.compatibility.compatible, false);
    assert.deepEqual(error.packet.compatibility.unsupported_paths, ["#/properties/status/oneOf"]);
    assert.deepEqual(error.packet.validation_results, []);
    return true;
  });
});

test("accepts enum values that contain schema-keyword-like data", () => {
  const currentSchema = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: "Literal enum",
    version: "1.0.0",
    type: "object",
    properties: {
      config: { enum: [{ oneOf: "literal data" }] },
      id: { type: "string" },
    },
    required: ["config", "id"],
    additionalProperties: false,
  };
  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema: {
      ...currentSchema,
      version: "1.1.0",
      properties: { ...currentSchema.properties, label: { type: "string" } },
    },
    samplePayloads: [{ config: { oneOf: "literal data" }, id: "literal-1" }],
    policy: compatibilityPolicy,
  });

  assert.equal(result.compatibility.compatible, true);
});

test("refuses unsupported keywords inside local definitions", () => {
  const currentSchema = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: "Definition validation",
    version: "1.0.0",
    type: "object",
    properties: { id: { type: "string" } },
    required: ["id"],
  };
  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema: {
      ...currentSchema,
      version: "1.1.0",
      $defs: { unsafe: { minProperties: 1 } },
      properties: { ...currentSchema.properties, config: { $ref: "#/$defs/unsafe" } },
    },
    samplePayloads: [{ id: "definition-1" }],
    policy: compatibilityPolicy,
  }), /unsupported schema keyword minProperties/);
});

test("reports exact validation errors and refuses a current-valid sample rejected by the proposal", () => {
  const input = {
    ...additiveInput,
    proposedSchema: {
      ...additiveInput.proposedSchema,
      version: "2.0.0",
      properties: {
        ...additiveInput.proposedSchema.properties,
        id: { type: "string", minLength: 8 },
      },
    },
    policy: {
      ...compatibilityPolicy,
      versioning_rule: "semver_major_for_breaking",
    },
  };

  assert.throws(() => evaluateCompatibility(input), (error) => {
    assert.deepEqual(error.packet.validation_results[0].proposed.errors, [{
      instance_path: "/id",
      keyword: "minLength",
      message: "must have length at least 8",
      schema_path: "#/properties/id/minLength",
    }]);
    return true;
  });
});

test("rejects inadequate sample coverage and policy version violations", () => {
  assert.throws(
    () => evaluateCompatibility({ ...additiveInput, samplePayloads: [] }),
    /at least one sample payload/,
  );
  assert.throws(
    () => evaluateCompatibility({
      ...additiveInput,
      proposedSchema: { ...additiveInput.proposedSchema, version: "1.2.1" },
    }),
    /minor version increase/,
  );
});

test("produces stable verdict and event digests across schema property order", () => {
  const reordered = {
    ...additiveInput,
    currentSchema: {
      ...currentCompatibilitySchema,
      properties: Object.fromEntries(Object.entries(currentCompatibilitySchema.properties).reverse()),
    },
    proposedSchema: {
      ...additiveInput.proposedSchema,
      properties: Object.fromEntries(Object.entries(additiveInput.proposedSchema.properties).reverse()),
    },
  };
  const first = evaluateCompatibility(additiveInput);
  const second = evaluateCompatibility(reordered);

  assert.equal(first.compatibility.verdict_digest, second.compatibility.verdict_digest);
  assert.equal(first.storage_event.event_digest, second.storage_event.event_digest);
});

const semverPolicy = {
  breaking_allowed: false,
  required_fields: [],
  versioning_rule: "semver",
};

function reviewSchema(title, version, propertySchema, options = {}) {
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title,
    version,
    type: "object",
    properties: { value: propertySchema },
    required: ["value"],
    additionalProperties: false,
    ...options,
  };
}

test("refuses local $ref siblings before producing an appendable event", () => {
  const currentSchema = reviewSchema("Ref siblings", "1.0.0", { $ref: "#/$defs/text" }, {
    $defs: { text: { type: "string" } },
  });
  const proposedSchema = reviewSchema("Ref siblings", "1.1.0", {
    $ref: "#/$defs/text",
    minLength: 2,
  }, { $defs: currentSchema.$defs });

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "ok" }],
    policy: semverPolicy,
  }), (error) => {
    assert.equal(error.name, "SchemaGuardRefusal");
    assert.match(error.message, /unsupported \$ref siblings.*#\/properties\/value/);
    assert.deepEqual(error.packet.compatibility.unsupported_paths, ["#/properties/value"]);
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("detects an optional property that narrows formerly additional values", () => {
  const currentSchema = reviewSchema("Additional property", "1.0.0", { type: "string" }, {
    additionalProperties: true,
  });
  const proposedSchema = {
    ...currentSchema,
    version: "2.0.0",
    properties: {
      ...currentSchema.properties,
      code: { type: "string" },
    },
  };

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline" }],
    policy: { ...semverPolicy, versioning_rule: "semver_major_for_breaking" },
  }), (error) => {
    assert.equal(error.packet.compatibility.compatible, false);
    assert.equal(error.packet.storage_event, null);
    assert.ok(error.packet.compatibility.breaking_changes.some((change) => change.field_path === "/code"));
    return true;
  });
});

test("detects required names that have no matching properties entry", () => {
  const currentSchema = reviewSchema("Required name", "1.0.0", { type: "string" }, {
    additionalProperties: true,
  });
  const proposedSchema = {
    ...currentSchema,
    version: "2.0.0",
    required: ["value", "undeclared"],
  };

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline", undeclared: 1 }],
    policy: { ...semverPolicy, versioning_rule: "semver_major_for_breaking" },
  }), (error) => {
    assert.ok(error.packet.compatibility.breaking_changes.some((change) => (
      change.policy_rule === "required_property_added" && change.field_path === "/undeclared"
    )));
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("applies const and enum conjunctively", () => {
  const currentSchema = reviewSchema("Const enum", "1.0.0", {
    const: "a",
    enum: ["a", "b"],
  });
  const proposedSchema = reviewSchema("Const enum", "2.0.0", {
    const: "a",
    enum: ["b"],
  });

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "a" }],
    policy: { ...semverPolicy, versioning_rule: "semver_major_for_breaking" },
  }), (error) => {
    assert.deepEqual(error.packet.validation_results[0].proposed.errors.map((entry) => entry.keyword), ["enum"]);
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("uses the strictest coexisting inclusive and exclusive bounds", () => {
  const currentSchema = reviewSchema("Conjunctive bounds", "1.0.0", {
    type: "number",
    minimum: 0,
    exclusiveMinimum: 10,
  });
  const proposedSchema = reviewSchema("Conjunctive bounds", "2.0.0", {
    type: "number",
    minimum: 20,
    exclusiveMinimum: 5,
  });

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: 21 }],
    policy: { ...semverPolicy, versioning_rule: "semver_major_for_breaking" },
  }), (error) => {
    assert.ok(error.packet.compatibility.breaking_changes.some((change) => change.policy_rule === "lower_bound_tightened"));
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("uses numeric exclusive bounds for draft-07", () => {
  const currentSchema = {
    ...reviewSchema("Draft-07 bounds", "1.0.0", { type: "number", exclusiveMinimum: 0 }),
    $schema: "http://json-schema.org/draft-07/schema#",
  };
  const proposedSchema = {
    ...reviewSchema("Draft-07 bounds", "2.0.0", { type: "number", exclusiveMinimum: 10 }),
    $schema: "http://json-schema.org/draft-07/schema#",
  };

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: 11 }],
    policy: { ...semverPolicy, versioning_rule: "semver_major_for_breaking" },
  }), (error) => {
    assert.ok(error.packet.compatibility.breaking_changes.some((change) => change.policy_rule === "lower_bound_tightened"));
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("allows an explicit property to broaden into additional properties", () => {
  const currentSchema = reviewSchema("Removed declaration", "1.0.0", { type: "string" }, {
    properties: {
      value: { type: "string" },
      code: { type: "string" },
    },
    required: ["value", "code"],
    additionalProperties: false,
  });
  const proposedSchema = {
    ...currentSchema,
    version: "1.1.0",
    properties: { value: { type: "string" } },
    additionalProperties: true,
  };

  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline", code: "A" }],
    policy: semverPolicy,
  });

  assert.equal(result.compatibility.compatible, true);
  assert.deepEqual(result.compatibility.breaking_changes, []);
});

test("allows a formerly undeclared required property to become explicit", () => {
  const currentSchema = reviewSchema("Explicit declaration", "1.0.0", { type: "string" }, {
    required: ["value", "code"],
    additionalProperties: true,
  });
  const proposedSchema = {
    ...currentSchema,
    version: "1.1.0",
    properties: {
      ...currentSchema.properties,
      code: {},
    },
  };

  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline", code: 7 }],
    policy: semverPolicy,
  });

  assert.equal(result.compatibility.compatible, true);
  assert.deepEqual(result.compatibility.breaking_changes, []);
});

test("explicitly refuses format validation that cannot be proven sound", () => {
  const currentSchema = reviewSchema("Format refusal", "1.0.0", { type: "string" });
  const proposedSchema = reviewSchema("Format refusal", "1.1.0", { type: "string", format: "date" });

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "2024-01-01" }],
    policy: semverPolicy,
  }), (error) => {
    assert.match(error.message, /unsupported schema format date/);
    assert.deepEqual(error.packet.compatibility.unsupported_paths, ["#/properties/value/format"]);
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

test("validates decimal multipleOf without binary floating-point error", () => {
  const currentSchema = reviewSchema("Decimal multiple", "1.0.0", { type: "number", multipleOf: 0.3 });
  const proposedSchema = reviewSchema("Decimal multiple", "1.1.0", { type: "number", multipleOf: 0.1 });
  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: 0.3 }],
    policy: semverPolicy,
  });

  assert.equal(result.compatibility.compatible, true);
  assert.equal(result.validation_results[0].proposed.valid, true);
});

test("counts Unicode code points for string length", () => {
  const currentSchema = reviewSchema("Unicode length", "1.0.0", { type: "string", maxLength: 1 });
  const proposedSchema = reviewSchema("Unicode length", "1.1.0", { type: "string", maxLength: 1 });
  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "😀" }],
    policy: semverPolicy,
  });

  assert.equal(result.validation_results[0].current.valid, true);
  assert.equal(result.validation_results[0].proposed.valid, true);
});

test("orders digest-bound paths without locale collation", () => {
  const currentSchema = reviewSchema("Path ordering", "1.0.0", { type: "string" });
  const proposedSchema = {
    ...currentSchema,
    version: "1.1.0",
    properties: {
      ...currentSchema.properties,
      z: {},
      "ä": {},
    },
  };
  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline" }],
    policy: { ...semverPolicy, versioning_rule: "semver_minor_for_additive" },
  });

  assert.deepEqual(result.migration_notes.map((note) => note.field_path), ["/z", "/ä"]);
});

test("compares large numeric SemVer prerelease identifiers exactly", () => {
  const currentSchema = reviewSchema("Prerelease precision", "1.0.0-9007199254740992", { type: "string" });
  const proposedSchema = reviewSchema("Prerelease precision", "1.0.0-9007199254740993", { type: "string" });
  const result = evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: "baseline" }],
    policy: semverPolicy,
  });

  assert.equal(result.compatibility.compatible, true);
});

test("refuses recursive array references without overflowing or exposing an event", () => {
  const node = { type: "array", items: { $ref: "#/$defs/node" } };
  const currentSchema = reviewSchema("Recursive array", "1.0.0", { $ref: "#/$defs/node" }, {
    $defs: { node },
  });
  const proposedSchema = { ...currentSchema, version: "1.1.0" };

  assert.throws(() => evaluateCompatibility({
    currentSchema,
    proposedSchema,
    samplePayloads: [{ value: [] }],
    policy: semverPolicy,
  }), (error) => {
    assert.equal(error.name, "SchemaGuardRefusal");
    assert.match(error.message, /recursive local \$ref is unsupported/);
    assert.equal(error.packet.storage_event, null);
    return true;
  });
});

function publishedVersionFixture() {
  const generated = {
    source_read: {
      source_handle: "fixture://current-additive.json?sha256=fixture",
      final_url: "fixture://current-additive.json/manifest.json?sha256=fixture",
      source_kind: "fixture",
      status: 200,
      fetched_at: "2026-07-15T12:00:00.000Z",
      bytes: 512,
      content_digest: "sha256:source",
      dialect: "2020-12",
    },
    ...evaluateCompatibility(additiveInput),
  };
  const eventRef = "schema_versions:Customer record:1";
  const appendResult = {
    status: "committed",
    event_ref: eventRef,
    idempotency_key: generated.storage_event.idempotency_key,
    provider: "local-json-event-store",
    provider_evidence: { store_id: "schema-guard-test" },
  };
  const readbackResult = {
    status: "read",
    events: [{
      event_ref: eventRef,
      event_type: generated.storage_event.event_type,
      idempotency_key: generated.storage_event.idempotency_key,
      event: generated.storage_event,
    }],
  };
  return { generated, appendResult, readbackResult };
}

test("finalizes only the event bound to the verdict digest", () => {
  const fixture = publishedVersionFixture();
  const output = finalizePublishedVersion(fixture);

  assert.deepEqual(Object.keys(output), [
    "source_read",
    "compatibility",
    "validation_results",
    "migration_notes",
    "publish_result",
  ]);
  assert.equal(output.publish_result.readback_verified, true);
  assert.equal(output.publish_result.event_ref, fixture.appendResult.event_ref);
  assert.equal(output.publish_result.schema_name, fixture.generated.storage_event.schema_name);
  assert.equal(output.publish_result.version, fixture.generated.storage_event.version);
  assert.equal(
    output.publish_result.verdict_digest,
    fixture.generated.compatibility.verdict_digest,
  );
  assert.equal(output.publish_result.append_status, "committed");
});

test("finalizes an idempotent replay when readback proves the same event", () => {
  const fixture = publishedVersionFixture();
  fixture.appendResult.status = "idempotent_replay";

  const output = finalizePublishedVersion(fixture);

  assert.equal(output.publish_result.append_status, "idempotent_replay");
  assert.equal(output.publish_result.readback_verified, true);
  assert.equal(output.publish_result.event_ref, fixture.appendResult.event_ref);
});

test("refuses an append that was not committed or has no event reference", () => {
  for (const appendResult of [
    { ...publishedVersionFixture().appendResult, status: "conflict" },
    { ...publishedVersionFixture().appendResult, event_ref: null },
  ]) {
    const fixture = publishedVersionFixture();
    assert.throws(
      () => finalizePublishedVersion({ ...fixture, appendResult }),
      /append|event reference/,
    );
  }
});

test("refuses an append without provider evidence", () => {
  for (const field of ["provider", "provider_evidence"]) {
    const fixture = publishedVersionFixture();
    delete fixture.appendResult[field];
    assert.throws(() => finalizePublishedVersion(fixture), /provider/);
  }
});

test("refuses readback with the wrong event type or idempotency key", () => {
  for (const mutation of [
    (record) => ({ ...record, event_type: "schema_guard.other.v1" }),
    (record) => ({ ...record, idempotency_key: "schema-guard:wrong" }),
  ]) {
    const fixture = publishedVersionFixture();
    fixture.readbackResult.events[0] = mutation(fixture.readbackResult.events[0]);
    assert.throws(() => finalizePublishedVersion(fixture), /event type|idempotency key/);
  }

  for (const field of ["event_type", "idempotency_key"]) {
    const fixture = publishedVersionFixture();
    fixture.readbackResult.events[0].event = {
      ...fixture.readbackResult.events[0].event,
      [field]: "schema-guard:wrong",
    };
    assert.throws(() => finalizePublishedVersion(fixture), /event type|idempotency key/);
  }

  const fixture = publishedVersionFixture();
  fixture.appendResult.idempotency_key = "schema-guard:wrong";
  assert.throws(() => finalizePublishedVersion(fixture), /idempotency key/);
});

function executeFinalizerFixture(inputTransport) {
  const fixture = publishedVersionFixture();
  const inputs = {
    generated: fixture.generated,
    append_result: fixture.appendResult,
    readback_result: fixture.readbackResult,
  };
  const env = { ...process.env };
  let inputRoot;
  if (inputTransport === "path") {
    inputRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-finalize-"));
    const inputPath = path.join(inputRoot, "inputs.json");
    writeFileSync(inputPath, JSON.stringify(inputs));
    env.RUNX_INPUTS_PATH = inputPath;
    delete env.RUNX_INPUTS_JSON;
  } else {
    env.RUNX_INPUTS_JSON = JSON.stringify(inputs);
    delete env.RUNX_INPUTS_PATH;
  }
  try {
    return spawnSync(process.execPath, [path.resolve("skills/schema-guard/finalize.mjs")], {
      encoding: "utf8",
      env,
    });
  } finally {
    if (inputRoot) rmSync(inputRoot, { recursive: true, force: true });
  }
}

test("finalizer reads both Runx input transports", () => {
  for (const inputTransport of ["json", "path"]) {
    const execution = executeFinalizerFixture(inputTransport);
    assert.equal(execution.status, 0, execution.stderr);
    assert.equal(JSON.parse(execution.stdout).publish_result.readback_verified, true);
  }
});

test("refuses readback with a mismatched schema identity, version, or verdict digest", () => {
  for (const mutateEvent of [
    (event) => ({ ...event, schema_name: "Other schema" }),
    (event) => ({ ...event, version: "9.9.9" }),
    (event) => ({ ...event, verdict_digest: "sha256:wrong" }),
  ]) {
    const fixture = publishedVersionFixture();
    const record = fixture.readbackResult.events[0];
    fixture.readbackResult.events[0] = { ...record, event: mutateEvent(record.event) };
    assert.throws(
      () => finalizePublishedVersion(fixture),
      /schema identity|schema version|verdict digest/,
    );
  }
});

test("refuses any persisted event field that differs from the generated event", () => {
  for (const mutateEvent of [
    (event) => ({ ...event, event_digest: "sha256:wrong" }),
    (event) => ({ ...event, source_schema_digest: "sha256:wrong" }),
    (event) => ({ ...event, policy: { ...event.policy, breaking_allowed: true } }),
    (event) => ({
      ...event,
      proposed_schema: { ...event.proposed_schema, description: "tampered after append" },
    }),
  ]) {
    const fixture = publishedVersionFixture();
    const record = fixture.readbackResult.events[0];
    fixture.readbackResult.events[0] = { ...record, event: mutateEvent(record.event) };
    assert.throws(
      () => finalizePublishedVersion(fixture),
      /persisted event does not match/,
    );
  }
});

test("refuses generated events with missing required identifiers", () => {
  for (const field of [
    "event_type",
    "idempotency_key",
    "schema_name",
    "version",
    "verdict_digest",
    "event_digest",
  ]) {
    const fixture = publishedVersionFixture();
    delete fixture.generated.storage_event[field];
    delete fixture.readbackResult.events[0].event[field];
    if (field === "event_type" || field === "idempotency_key") {
      delete fixture.readbackResult.events[0][field];
    }
    if (field === "idempotency_key") {
      delete fixture.appendResult.idempotency_key;
    }
    assert.throws(
      () => finalizePublishedVersion(fixture),
      /required/,
      field,
    );
  }
});

test("refuses readback that does not contain the appended event reference", () => {
  const fixture = publishedVersionFixture();
  fixture.readbackResult.events[0].event_ref = "schema_versions:Customer record:2";
  assert.throws(() => finalizePublishedVersion(fixture), /event reference/);
});

function executeRegistryStagingFixture({
  inputTransport = "json",
  sourceHandle,
  proposedSchema = additiveInput.proposedSchema,
  finalize = false,
} = {}) {
  const stagingRoot = mkdtempSync(path.join(os.tmpdir(), "schema-guard-registry-"));
  const skillRoot = path.join(stagingRoot, "schema-guard");
  const fixtureName = "current-additive.json";
  const fixtureDir = path.join(skillRoot, "harness-fixtures", fixtureName);
  const currentContent = JSON.stringify(currentCompatibilitySchema);
  const source = sourceHandle || fixtureHandle(fixtureName, currentContent);
  const inputs = {
    source_handle: source,
    proposed_schema: proposedSchema,
    sample_payloads: additiveInput.samplePayloads,
    compatibility_policy: additiveInput.policy,
  };

  try {
    mkdirSync(path.join(skillRoot, "runtime"), { recursive: true });
    mkdirSync(fixtureDir, { recursive: true });
    copyFileSync(path.resolve("skills/schema-guard/run.mjs"), path.join(skillRoot, "run.mjs"));
    copyFileSync(path.resolve("skills/schema-guard/finalize.mjs"), path.join(skillRoot, "finalize.mjs"));
    copyFileSync(
      path.resolve("skills/schema-guard/runtime/run.mjs"),
      path.join(skillRoot, "runtime/run.mjs"),
    );
    writeFileSync(path.join(fixtureDir, "manifest.json"), JSON.stringify({ content: currentContent }));

    const env = { ...process.env };
    if (inputTransport === "path") {
      const inputPath = path.join(stagingRoot, "inputs.json");
      writeFileSync(inputPath, JSON.stringify(inputs));
      env.RUNX_INPUTS_PATH = inputPath;
      delete env.RUNX_INPUTS_JSON;
    } else {
      env.RUNX_INPUTS_JSON = JSON.stringify(inputs);
      delete env.RUNX_INPUTS_PATH;
    }
    const runner = spawnSync(process.execPath, [path.join(skillRoot, "run.mjs")], {
      cwd: stagingRoot,
      encoding: "utf8",
      env,
    });
    if (!finalize) return runner;

    const generated = JSON.parse(runner.stdout).evaluation_result;
    const eventRef = "schema_versions:Customer record:staged";
    const appendResult = {
      status: "committed",
      event_ref: eventRef,
      idempotency_key: generated.storage_event.idempotency_key,
      provider: "local-json-event-store",
      provider_evidence: { store_id: "schema-guard-staged-test" },
    };
    const readbackResult = {
      status: "read",
      events: [{
        event_ref: eventRef,
        event_type: generated.storage_event.event_type,
        idempotency_key: generated.storage_event.idempotency_key,
        event: generated.storage_event,
      }],
    };
    env.RUNX_INPUTS_JSON = JSON.stringify({
      generated,
      append_result: appendResult,
      readback_result: readbackResult,
    });
    delete env.RUNX_INPUTS_PATH;
    const finalizer = spawnSync(process.execPath, [path.join(skillRoot, "finalize.mjs")], {
      cwd: stagingRoot,
      encoding: "utf8",
      env,
    });
    return { runner, finalizer };
  } finally {
    rmSync(stagingRoot, { recursive: true, force: true });
  }
}

test("runs from sidecars retained by registry publishing", () => {
  const execution = executeRegistryStagingFixture();
  assert.equal(execution.status, 0, execution.stderr);
  const packet = JSON.parse(execution.stdout);
  assert.equal(packet.evaluation_result.compatibility.compatible, true);
  assert.equal(packet.evaluation_result.source_read.source_kind, "fixture");
  assert.equal(Object.hasOwn(packet.evaluation_result.source_read, "content"), false);
});

test("runs evaluation and finalization from one staged publish layout", () => {
  const execution = executeRegistryStagingFixture({ finalize: true });
  assert.equal(execution.runner.status, 0, execution.runner.stderr);
  assert.equal(execution.finalizer.status, 0, execution.finalizer.stderr);
  assert.equal(JSON.parse(execution.finalizer.stdout).publish_result.readback_verified, true);
});

test("reads Runx inputs from RUNX_INPUTS_PATH", () => {
  const execution = executeRegistryStagingFixture({ inputTransport: "path" });
  assert.equal(execution.status, 0, execution.stderr);
  assert.equal(JSON.parse(execution.stdout).evaluation_result.storage_event.event_type,
    "schema_guard.version_recorded.v1");
});

test("serializes refusal diagnostics without leaking source credentials", () => {
  const secret = "do-not-leak-this-token";
  const execution = executeRegistryStagingFixture({
    sourceHandle: `https://user:${secret}@raw.githubusercontent.com/acme/contracts/0123456789abcdef/schema.json`,
  });

  assert.notEqual(execution.status, 0);
  const output = `${execution.stdout}${execution.stderr}`;
  assert.equal(output.includes(secret), false);
  const diagnostic = JSON.parse(execution.stdout);
  assert.equal(diagnostic.diagnostic.code, "schema_guard_refused");
  assert.match(diagnostic.diagnostic.message, /credentials/);
});

test("exposes the refusal evaluation result for graph refusal handling", () => {
  const execution = executeRegistryStagingFixture({
    proposedSchema: unsupportedInput.proposedSchema,
  });

  assert.notEqual(execution.status, 0);
  const output = JSON.parse(execution.stdout);
  assert.equal(output.evaluation_result.compatibility.compatible, false);
  assert.equal(output.evaluation_result.storage_event, null);
});
