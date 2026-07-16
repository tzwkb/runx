import { createHash } from "node:crypto";
import { open, realpath } from "node:fs/promises";
import path from "node:path";

const MAX_SOURCE_BYTES = 5 * 1024 * 1024;
const MAX_CONTENTS_RESPONSE_BYTES = 7 * 1024 * 1024;
const MAX_FIXTURE_MANIFEST_BYTES = Math.ceil(MAX_SOURCE_BYTES * (4 / 3)) + (64 * 1024);
const MAX_RETRIES = 3;
const REQUEST_TIMEOUT_MS = 10_000;
const COMMIT_PATTERN = /^[0-9a-f]{7,40}$/i;
const SHA256_PATTERN = /^[0-9a-f]{64}$/i;
const SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

export class SchemaGuardRefusal extends Error {
  constructor(message, packet) {
    super(`Schema Guard refused: ${message}`);
    this.name = "SchemaGuardRefusal";
    if (packet !== undefined) {
      this.packet = packet;
    }
  }
}

function refusal(message, packet) {
  return new SchemaGuardRefusal(message, packet);
}

function isSchemaGuardRefusal(error) {
  return error?.name === "SchemaGuardRefusal";
}

function sha256(content) {
  return `sha256:${createHash("sha256").update(content).digest("hex")}`;
}

function isCommit(value) {
  return COMMIT_PATTERN.test(value);
}

function requireCommit(value) {
  if (!isCommit(value)) {
    throw refusal("schema source must use an immutable commit SHA");
  }
  return value;
}

function validateFixtureName(url) {
  if (url.port || url.hash) {
    throw refusal("fixture source must identify one registry-retained fixture");
  }

  const name = `${url.hostname}${url.pathname}`.replace(/^\/+/, "");
  if (!name || name.includes("\\")
    || name.split("/").some((part) => !part || part === "." || part === "..")) {
    throw refusal("fixture source must identify one registry-retained fixture");
  }
  return name;
}

function normalizeFixtureSource(url, handle) {
  const digest = url.searchParams.get("sha256");
  if (url.searchParams.size !== 1 || !digest || !SHA256_PATTERN.test(digest)) {
    throw refusal("fixture source must include exactly one SHA-256 digest as ?sha256=<64 hex>");
  }

  const manifestUrl = new URL(url.href);
  manifestUrl.pathname = `${manifestUrl.pathname.replace(/\/$/, "")}/manifest.json`;
  return {
    kind: "fixture",
    source_handle: handle,
    fixture_name: validateFixtureName(url),
    expected_content_digest: `sha256:${digest.toLowerCase()}`,
    manifest_url: manifestUrl.href,
  };
}

export function normalizeSourceHandle(handle) {
  if (typeof handle !== "string" || !handle || handle !== handle.trim()) {
    throw refusal("source handle must be a non-empty string");
  }

  let url;
  try {
    url = new URL(handle);
  } catch {
    throw refusal("unsupported schema source");
  }

  if (url.username || url.password) {
    throw refusal("schema source URL must not contain credentials");
  }

  if (url.protocol === "fixture:") {
    return normalizeFixtureSource(url, handle);
  }

  if (url.protocol !== "https:") {
    throw refusal("schema source must use HTTPS");
  }

  if (url.hostname === "api.github.com") {
    const parts = url.pathname.split("/").filter(Boolean);
    const isContentsPath = parts.length >= 5
      && parts[0] === "repos"
      && parts[3] === "contents";
    if (!isContentsPath || url.hash || url.searchParams.size !== 1) {
      throw refusal("unsupported schema source");
    }
    const commit = requireCommit(url.searchParams.get("ref") || "");
    return {
      kind: "github_contents",
      source_handle: handle,
      commit,
      url: url.href,
    };
  }

  if (url.hostname === "raw.githubusercontent.com") {
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length < 4 || url.search || url.hash) {
      throw refusal("unsupported schema source");
    }
    const commit = requireCommit(parts[2]);
    return {
      kind: "github_raw",
      source_handle: handle,
      commit,
      url: url.href,
    };
  }

  throw refusal("unsupported schema source");
}

function sourceRecord(source, content, options, details = {}) {
  const fetchedAt = options.now ? options.now() : new Date();
  const fetched_at = fetchedAt instanceof Date ? fetchedAt.toISOString() : String(fetchedAt);
  const bytes = Buffer.byteLength(content, "utf8");
  if (bytes > MAX_SOURCE_BYTES) {
    throw refusal("schema source exceeds the 5 MiB limit");
  }

  return {
    source_handle: source.source_handle,
    final_url: details.final_url || source.url,
    source_kind: source.kind,
    status: details.status || 200,
    fetched_at,
    bytes,
    content_digest: sha256(content),
    content,
    ...(details.blob_sha ? { blob_sha: details.blob_sha } : {}),
    ...(details.repository_file_url ? { repository_file_url: details.repository_file_url } : {}),
  };
}

function parseContentsResponse(body) {
  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    throw refusal("GitHub Contents response was not JSON");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw refusal("GitHub Contents response was not a file");
  }
  if (payload.encoding !== "base64" || typeof payload.content !== "string") {
    throw refusal("GitHub Contents response must contain base64 file content");
  }

  const encoded = payload.content.replace(/\s/g, "");
  if (!encoded || encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
    throw refusal("GitHub Contents response contains invalid base64");
  }
  return {
    content: Buffer.from(encoded, "base64").toString("utf8"),
    blob_sha: typeof payload.sha === "string" ? payload.sha : undefined,
    repository_file_url: typeof payload.html_url === "string" ? payload.html_url : undefined,
  };
}

function isTransientStatus(status) {
  return status === 408 || status === 429 || status >= 500;
}

function defaultSleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function readResponseText(response, maxBytes) {
  const declaredLength = Number(response.headers?.get?.("content-length"));
  if (Number.isSafeInteger(declaredLength) && declaredLength > maxBytes) {
    throw refusal("schema source exceeds the 5 MiB limit");
  }

  if (!response.body || typeof response.body[Symbol.asyncIterator] !== "function") {
    throw refusal("schema source response must expose an async body stream");
  }

  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    let buffer;
    if (Buffer.isBuffer(chunk)) {
      buffer = chunk;
    } else if (typeof chunk === "string" || chunk instanceof ArrayBuffer) {
      buffer = Buffer.from(chunk);
    } else if (ArrayBuffer.isView(chunk)) {
      buffer = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    } else {
      throw refusal("schema source response contains an unsupported body chunk");
    }
    bytes += buffer.length;
    if (bytes > maxBytes) {
      throw refusal("schema source exceeds the 5 MiB limit");
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks, bytes).toString("utf8");
}

async function fetchHttpsSource(source, options) {
  const request = options.fetch || globalThis.fetch;
  if (typeof request !== "function") {
    throw refusal("fetch is unavailable for schema source reads");
  }
  const sleep = options.sleep || defaultSleep;

  for (let attempt = 0; attempt <= MAX_RETRIES; attempt += 1) {
    let response;
    try {
      response = await request(source.url, {
        headers: { accept: source.kind === "github_contents" ? "application/vnd.github+json" : "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (error) {
      if (isSchemaGuardRefusal(error) || attempt === MAX_RETRIES) {
        throw error;
      }
      await sleep(Math.min(100 * (2 ** attempt), 1_000));
      continue;
    }

    const status = Number(response?.status);
    if (!response?.ok) {
      const error = refusal(`schema source returned HTTP ${Number.isFinite(status) ? status : "unknown"}`);
      if (!isTransientStatus(status) || attempt === MAX_RETRIES) {
        throw error;
      }
      await sleep(Math.min(100 * (2 ** attempt), 1_000));
      continue;
    }
    try {
      const body = await readResponseText(
        response,
        source.kind === "github_contents" ? MAX_CONTENTS_RESPONSE_BYTES : MAX_SOURCE_BYTES,
      );
      const details = source.kind === "github_contents"
        ? parseContentsResponse(body)
        : { content: body };
      return sourceRecord(source, details.content, options, {
        status,
        blob_sha: details.blob_sha,
        repository_file_url: details.repository_file_url,
      });
    } catch (error) {
      if (isSchemaGuardRefusal(error) || attempt === MAX_RETRIES) {
        throw error;
      }
      await sleep(Math.min(100 * (2 ** attempt), 1_000));
    }
  }

  throw refusal("schema source could not be read");
}

function fixtureContent(manifest) {
  if (typeof manifest.content === "string") {
    return manifest.content;
  }
  if (typeof manifest.content_base64 === "string") {
    return Buffer.from(manifest.content_base64, "base64").toString("utf8");
  }
  if (manifest.document && typeof manifest.document === "object" && !Array.isArray(manifest.document)) {
    return JSON.stringify(manifest.document);
  }
  if (manifest.schema_document && typeof manifest.schema_document === "object" && !Array.isArray(manifest.schema_document)) {
    return JSON.stringify(manifest.schema_document);
  }
  if (manifest.$schema) {
    return JSON.stringify(manifest);
  }
  throw refusal("fixture manifest does not retain schema content");
}

function isPathWithin(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative !== ""
    && relative !== ".."
    && !relative.startsWith(`..${path.sep}`)
    && !path.isAbsolute(relative);
}

async function readFixtureManifest(source, fixtureRoot) {
  let root;
  let manifestPath;
  try {
    root = await realpath(path.resolve(fixtureRoot));
    manifestPath = await realpath(path.resolve(root, source.fixture_name, "manifest.json"));
  } catch (error) {
    throw refusal(`fixture manifest could not be resolved: ${error.message}`);
  }
  if (!isPathWithin(root, manifestPath)) {
    throw refusal("fixture manifest escapes fixtureRoot");
  }

  const handle = await open(manifestPath, "r");
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile()) {
      throw refusal("fixture manifest must be a file");
    }
    if (metadata.size > MAX_FIXTURE_MANIFEST_BYTES) {
      throw refusal("fixture manifest exceeds the bounded read limit");
    }

    const chunks = [];
    let bytes = 0;
    while (true) {
      const remaining = (MAX_FIXTURE_MANIFEST_BYTES + 1) - bytes;
      const buffer = Buffer.alloc(Math.min(64 * 1024, remaining));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) {
        break;
      }
      bytes += bytesRead;
      if (bytes > MAX_FIXTURE_MANIFEST_BYTES) {
        throw refusal("fixture manifest exceeds the bounded read limit");
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, bytes).toString("utf8");
  } finally {
    await handle.close();
  }
}

async function fetchFixtureSource(source, options) {
  if (typeof options.fixtureRoot !== "string" || !options.fixtureRoot) {
    throw refusal("fixture source requires fixtureRoot");
  }
  let manifest;
  try {
    manifest = JSON.parse(await readFixtureManifest(source, options.fixtureRoot));
  } catch (error) {
    if (error.message.startsWith("Schema Guard refused:")) {
      throw error;
    }
    throw refusal(`fixture manifest could not be read: ${error.message}`);
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw refusal("fixture manifest must be an object");
  }
  const content = fixtureContent(manifest);
  if (sha256(content) !== source.expected_content_digest) {
    throw refusal("fixture content digest mismatch");
  }
  return sourceRecord(source, content, options, {
    final_url: source.manifest_url,
  });
}

export async function fetchSchemaSource(handle, options = {}) {
  const source = normalizeSourceHandle(handle);
  return source.kind === "fixture"
    ? fetchFixtureSource(source, options)
    : fetchHttpsSource(source, options);
}

function parseVersion(version, label) {
  const match = SEMVER_PATTERN.exec(version);
  if (!match) {
    throw refusal(`${label} schema version must be a valid semantic version`);
  }
  const [major, minor, patch] = match.slice(1, 4).map(Number);
  if (![major, minor, patch].every(Number.isSafeInteger)) {
    throw refusal(`${label} schema version must use safe semantic version integers`);
  }
  return {
    major,
    minor,
    patch,
    prerelease: match[4] ? match[4].split(".") : [],
    build: match[5] ? match[5].split(".") : [],
  };
}

function pointerAt(tokens) {
  return tokens.length === 0 ? "#" : `#/${tokens.map((token) => token.replace(/~/g, "~0").replace(/\//g, "~1")).join("/")}`;
}

const UNSUPPORTED_SCHEMA_KEYWORDS = new Set([
  "allOf",
  "anyOf",
  "oneOf",
  "not",
  "if",
  "then",
  "else",
  "unevaluatedProperties",
  "unevaluatedItems",
  "contains",
  "propertyNames",
  "patternProperties",
  "dependencies",
  "dependentRequired",
  "dependentSchemas",
  "prefixItems",
]);

const SUPPORTED_SCHEMA_KEYWORDS = new Set([
  "$schema",
  "$id",
  "$anchor",
  "$ref",
  "$comment",
  "title",
  "description",
  "default",
  "examples",
  "deprecated",
  "readOnly",
  "writeOnly",
  "contentEncoding",
  "contentMediaType",
  "version",
  "definitions",
  "$defs",
  "type",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "minItems",
  "maxItems",
  "uniqueItems",
  "enum",
  "const",
  "minimum",
  "exclusiveMinimum",
  "maximum",
  "exclusiveMaximum",
  "multipleOf",
  "minLength",
  "maxLength",
  "pattern",
  "format",
]);

function refTokens(ref) {
  return ref.slice(2).split("/").map((token) => token.replace(/~1/g, "/").replace(/~0/g, "~"));
}

function validateReferences(document, value, tokens = [], refStack = []) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw refusal(`schema at ${pointerAt(tokens)} must be an object`);
  for (const keyword of ["$dynamicRef", "$recursiveRef"]) {
    if (Object.hasOwn(value, keyword)) {
      throw refusal(`unsupported schema keyword ${keyword} at ${pointerAt([...tokens, keyword])}`);
    }
  }
  for (const keyword of UNSUPPORTED_SCHEMA_KEYWORDS) {
    if (Object.hasOwn(value, keyword)) {
      throw refusal(`unsupported schema keyword ${keyword} at ${pointerAt([...tokens, keyword])}`);
    }
  }
  if (Object.hasOwn(value, "$ref")) {
    const ref = value.$ref;
    if (typeof ref !== "string" || (!ref.startsWith("#/definitions/") && !ref.startsWith("#/$defs/"))) {
      throw refusal(`${pointerAt(tokens)}/$ref must be a local JSON Pointer into definitions or $defs`);
    }
    if (Object.keys(value).length > 1) {
      throw refusal(`unsupported $ref siblings at ${pointerAt(tokens)}`);
    }
    if (refStack.includes(ref)) {
      throw refusal(`recursive local $ref is unsupported: ${ref}`);
    }
    validateReferences(document, resolvePointer(document, ref), refTokens(ref), [...refStack, ref]);
  }
  for (const keyword of ["definitions", "$defs", "properties"]) {
    if (!Object.hasOwn(value, keyword)) continue;
    const entries = value[keyword];
    if (!entries || typeof entries !== "object" || Array.isArray(entries)) {
      throw refusal(`schema ${keyword} must be an object at ${pointerAt([...tokens, keyword])}`);
    }
    for (const [key, child] of Object.entries(entries)) {
      validateReferences(document, child, [...tokens, keyword, key], refStack);
    }
  }
  for (const keyword of ["items", "additionalProperties"]) {
    if (Object.hasOwn(value, keyword) && typeof value[keyword] === "object" && value[keyword] !== null && !Array.isArray(value[keyword])) {
      validateReferences(document, value[keyword], [...tokens, keyword], refStack);
    }
  }
}

function resolvePointer(document, ref) {
  if (typeof ref !== "string" || (!ref.startsWith("#/definitions/") && !ref.startsWith("#/$defs/"))) {
    throw refusal("$ref must be a local JSON Pointer into definitions or $defs");
  }
  const tokens = refTokens(ref);
  let current = document;
  for (const token of tokens) {
    if (!current || typeof current !== "object" || !Object.hasOwn(current, token)) {
      throw refusal(`local $ref does not resolve: ${ref}`);
    }
    current = current[token];
  }
  return current;
}

export function normalizeSchema(document, label) {
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    throw refusal(`${label || "schema"} schema must be an object`);
  }
  if (typeof label !== "string" || !label) {
    throw refusal("schema label must be a non-empty string");
  }
  if (typeof document.title !== "string" || !document.title) {
    throw refusal(`${label} schema must include title`);
  }
  if (typeof document.version !== "string") {
    throw refusal(`${label} schema must include version`);
  }

  const dialects = new Map([
    ["http://json-schema.org/draft-07/schema#", "draft-07"],
    ["https://json-schema.org/draft-07/schema#", "draft-07"],
    ["https://json-schema.org/draft/2020-12/schema", "2020-12"],
    ["https://json-schema.org/draft/2020-12/schema#", "2020-12"],
  ]);
  const dialect = dialects.get(document.$schema);
  if (!dialect) {
    throw refusal(`${label} schema uses an unsupported JSON Schema dialect`);
  }

  validateReferences(document, document);
  return {
    label,
    document,
    dialect,
    title: document.title,
    version: document.version,
    version_parts: parseVersion(document.version, label),
    resolveRef: (ref) => resolvePointer(document, ref),
  };
}

const JSON_TYPES = ["array", "boolean", "integer", "null", "number", "object", "string"];
const BREAKING_RULE_ORDER = [
  "property_removed",
  "required_property_added",
  "property_made_required",
  "required_field_demoted",
  "type_narrowed",
  "enum_narrowed",
  "const_changed",
  "lower_bound_tightened",
  "upper_bound_tightened",
  "multiple_of_narrowed",
  "min_length_tightened",
  "max_length_tightened",
  "pattern_narrowed",
  "format_narrowed",
  "min_items_tightened",
  "max_items_tightened",
  "unique_items_tightened",
  "array_items_narrowed",
  "additional_properties_narrowed",
];

function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw refusal("schema values must be finite JSON numbers");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw refusal("schema values must be JSON values");
}

function canonicalClone(value) {
  return JSON.parse(canonicalJson(value));
}

function canonicalDigest(value) {
  return sha256(canonicalJson(value));
}

function compareStrings(left, right) {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function dataPointer(tokens) {
  return tokens.length === 0 ? "" : `/${tokens.map((token) => token.replace(/~/g, "~0").replace(/\//g, "~1")).join("/")}`;
}

function pointerTokens(pointer, label) {
  if (typeof pointer !== "string" || !pointer.startsWith("/") || pointer === "/") {
    throw refusal(`${label} must be a non-root JSON Pointer`);
  }
  return pointer.slice(1).split("/").map((token) => token.replace(/~1/g, "/").replace(/~0/g, "~"));
}

function schemaObject(value, pointer) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw refusal(`schema at ${pointer} must be an object`);
  }
  return value;
}

function schemaAt(schema, normalized, seen = new Set()) {
  let current = schemaObject(schema, "schema");
  while (Object.hasOwn(current, "$ref")) {
    const ref = current.$ref;
    if (seen.has(ref)) {
      throw refusal(`recursive local $ref is unsupported: ${ref}`);
    }
    seen.add(ref);
    current = normalized.resolveRef(ref);
  }
  return current;
}

function typeSet(schema) {
  if (!Object.hasOwn(schema, "type")) {
    return new Set(JSON_TYPES);
  }
  const values = Array.isArray(schema.type) ? schema.type : [schema.type];
  if (values.length === 0 || values.some((value) => !JSON_TYPES.includes(value))) {
    throw refusal("schema type must name one or more JSON types");
  }
  return new Set(values);
}

function typeAllows(set, type) {
  return set.has(type) || (type === "integer" && set.has("number"));
}

function typeSetIncluded(current, proposed) {
  return [...current].every((type) => typeAllows(proposed, type));
}

function enumValues(schema) {
  let values = null;
  if (Object.hasOwn(schema, "enum")) {
    if (!Array.isArray(schema.enum) || schema.enum.length === 0) {
      throw refusal("schema enum must be a non-empty array");
    }
    values = [...new Set(schema.enum.map((value) => canonicalJson(value)))].sort();
  }
  if (Object.hasOwn(schema, "const")) {
    const constValue = canonicalJson(schema.const);
    values = values === null ? [constValue] : values.filter((value) => value === constValue);
  }
  return values;
}

function stricterLower(left, right) {
  if (!left) return right;
  if (!right) return left;
  if (left.value !== right.value) return left.value > right.value ? left : right;
  return left.exclusive ? left : right;
}

function stricterUpper(left, right) {
  if (!left) return right;
  if (!right) return left;
  if (left.value !== right.value) return left.value < right.value ? left : right;
  return left.exclusive ? left : right;
}

function lowerBound(schema, dialect) {
  const hasMinimum = Object.hasOwn(schema, "minimum");
  if (hasMinimum && (!Number.isFinite(schema.minimum))) {
    throw refusal("schema minimum must be a finite number");
  }
  let bound = hasMinimum ? { value: schema.minimum, exclusive: false, keyword: "minimum" } : null;
  if (Object.hasOwn(schema, "exclusiveMinimum")) {
    if (!Number.isFinite(schema.exclusiveMinimum)) {
      throw refusal("schema exclusiveMinimum must be a finite number");
    }
    bound = stricterLower(bound, { value: schema.exclusiveMinimum, exclusive: true, keyword: "exclusiveMinimum" });
  }
  return bound;
}

function upperBound(schema, dialect) {
  const hasMaximum = Object.hasOwn(schema, "maximum");
  if (hasMaximum && (!Number.isFinite(schema.maximum))) {
    throw refusal("schema maximum must be a finite number");
  }
  let bound = hasMaximum ? { value: schema.maximum, exclusive: false, keyword: "maximum" } : null;
  if (Object.hasOwn(schema, "exclusiveMaximum")) {
    if (!Number.isFinite(schema.exclusiveMaximum)) {
      throw refusal("schema exclusiveMaximum must be a finite number");
    }
    bound = stricterUpper(bound, { value: schema.exclusiveMaximum, exclusive: true, keyword: "exclusiveMaximum" });
  }
  return bound;
}

function lowerTightened(current, proposed) {
  if (!proposed) return false;
  if (!current) return true;
  return proposed.value > current.value
    || (proposed.value === current.value && proposed.exclusive && !current.exclusive);
}

function upperTightened(current, proposed) {
  if (!proposed) return false;
  if (!current) return true;
  return proposed.value < current.value
    || (proposed.value === current.value && proposed.exclusive && !current.exclusive);
}

function integerValue(value, keyword) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw refusal(`schema ${keyword} must be a non-negative safe integer`);
  }
  return value;
}

function decimalFraction(value) {
  const [mantissa, exponentText = "0"] = String(value).toLowerCase().split("e");
  const negative = mantissa.startsWith("-");
  const unsigned = negative ? mantissa.slice(1) : mantissa;
  const [whole, fraction = ""] = unsigned.split(".");
  let numerator = BigInt(`${negative ? "-" : ""}${whole}${fraction}`);
  let scale = fraction.length - Number(exponentText);
  if (scale < 0) {
    numerator *= 10n ** BigInt(-scale);
    scale = 0;
  }
  while (scale > 0 && numerator % 10n === 0n) {
    numerator /= 10n;
    scale -= 1;
  }
  return { numerator, scale };
}

function isDecimalMultiple(value, multiple) {
  const left = decimalFraction(value);
  const right = decimalFraction(multiple);
  const scale = Math.max(left.scale, right.scale);
  const leftInteger = left.numerator * (10n ** BigInt(scale - left.scale));
  const rightInteger = right.numerator * (10n ** BigInt(scale - right.scale));
  return leftInteger % rightInteger === 0n;
}

function getProperties(schema) {
  if (!Object.hasOwn(schema, "properties")) return {};
  if (!schema.properties || typeof schema.properties !== "object" || Array.isArray(schema.properties)) {
    throw refusal("schema properties must be an object");
  }
  return schema.properties;
}

function getRequired(schema) {
  if (!Object.hasOwn(schema, "required")) return new Set();
  if (!Array.isArray(schema.required) || schema.required.some((name) => typeof name !== "string" || !name)) {
    throw refusal("schema required must be an array of property names");
  }
  return new Set(schema.required);
}

function additionalProperties(schema) {
  if (!Object.hasOwn(schema, "additionalProperties")) return true;
  const value = schema.additionalProperties;
  if (typeof value !== "boolean" && (!value || typeof value !== "object" || Array.isArray(value))) {
    throw refusal("schema additionalProperties must be a boolean or schema object");
  }
  return value;
}

function getItems(schema) {
  if (!Object.hasOwn(schema, "items")) return null;
  if (!schema.items || typeof schema.items !== "object" || Array.isArray(schema.items)) {
    throw refusal("schema items must be a schema object");
  }
  return schema.items;
}

function validateSchemaSurface(value, normalized, tokens = []) {
  const schema = schemaObject(value, pointerAt(tokens));
  for (const key of Object.keys(schema)) {
    if (!SUPPORTED_SCHEMA_KEYWORDS.has(key) && !key.startsWith("x-")) {
      throw refusal(`unsupported schema keyword ${key} at ${pointerAt([...tokens, key])}`);
    }
  }
  if (Object.hasOwn(schema, "format")) {
    throw refusal(`unsupported schema format ${String(schema.format)} at ${pointerAt([...tokens, "format"])}`);
  }
  typeSet(schema);
  enumValues(schema);
  lowerBound(schema, normalized.dialect);
  upperBound(schema, normalized.dialect);
  for (const keyword of ["minItems", "maxItems", "minLength", "maxLength"]) {
    if (Object.hasOwn(schema, keyword)) integerValue(schema[keyword], keyword);
  }
  if (Object.hasOwn(schema, "multipleOf") && (!Number.isFinite(schema.multipleOf) || schema.multipleOf <= 0)) {
    throw refusal("schema multipleOf must be a positive finite number");
  }
  if (Object.hasOwn(schema, "pattern")) {
    if (typeof schema.pattern !== "string") throw refusal("schema pattern must be a string");
    try {
      new RegExp(schema.pattern, "u");
    } catch {
      throw refusal(`schema pattern is invalid at ${pointerAt([...tokens, "pattern"])}`);
    }
  }
  getRequired(schema);
  const properties = getProperties(schema);
  for (const key of Object.keys(properties)) {
    validateSchemaSurface(properties[key], normalized, [...tokens, "properties", key]);
  }
  for (const keyword of ["definitions", "$defs"]) {
    if (!Object.hasOwn(schema, keyword)) continue;
    const definitions = schema[keyword];
    if (!definitions || typeof definitions !== "object" || Array.isArray(definitions)) {
      throw refusal(`schema ${keyword} must be an object at ${pointerAt([...tokens, keyword])}`);
    }
    for (const key of Object.keys(definitions)) {
      validateSchemaSurface(definitions[key], normalized, [...tokens, keyword, key]);
    }
  }
  const items = getItems(schema);
  if (items) validateSchemaSurface(items, normalized, [...tokens, "items"]);
  const additional = additionalProperties(schema);
  if (additional !== true && additional !== false) {
    validateSchemaSurface(additional, normalized, [...tokens, "additionalProperties"]);
  }
}

function comparisonContext(current, proposed, path, breaking, additive) {
  return {
    current,
    proposed,
    path,
    breaking,
    additive,
    record(rule, oldContract, newContract, fieldPath = path) {
      breaking.push({
        field_path: fieldPath,
        old_contract: oldContract === undefined ? null : canonicalClone(oldContract),
        new_contract: newContract === undefined ? null : canonicalClone(newContract),
        policy_rule: rule,
      });
    },
  };
}

function compareOptionalLimit(current, proposed, keyword, rule, context) {
  const currentValue = Object.hasOwn(current, keyword) ? integerValue(current[keyword], keyword) : null;
  const proposedValue = Object.hasOwn(proposed, keyword) ? integerValue(proposed[keyword], keyword) : null;
  const tightened = keyword.startsWith("min")
    ? proposedValue !== null && (currentValue === null || proposedValue > currentValue)
    : proposedValue !== null && (currentValue === null || proposedValue < currentValue);
  if (tightened) context.record(rule, current, proposed);
}

function compareSchema(currentValue, proposedValue, context) {
  const current = schemaAt(currentValue, context.current);
  const proposed = schemaAt(proposedValue, context.proposed);
  const currentTypes = typeSet(current);
  const proposedTypes = typeSet(proposed);
  if (!typeSetIncluded(currentTypes, proposedTypes)) {
    context.record("type_narrowed", current, proposed);
  }

  const currentEnum = enumValues(current);
  const proposedEnum = enumValues(proposed);
  if (proposedEnum && (!currentEnum || !currentEnum.every((value) => proposedEnum.includes(value)))) {
    context.record(Object.hasOwn(current, "const") || Object.hasOwn(proposed, "const") ? "const_changed" : "enum_narrowed", current, proposed);
  }

  if (lowerTightened(lowerBound(current, context.current.dialect), lowerBound(proposed, context.proposed.dialect))) {
    context.record("lower_bound_tightened", current, proposed);
  }
  if (upperTightened(upperBound(current, context.current.dialect), upperBound(proposed, context.proposed.dialect))) {
    context.record("upper_bound_tightened", current, proposed);
  }
  const currentMultiple = Object.hasOwn(current, "multipleOf") ? current.multipleOf : null;
  const proposedMultiple = Object.hasOwn(proposed, "multipleOf") ? proposed.multipleOf : null;
  if (proposedMultiple !== null && (currentMultiple === null || !isDecimalMultiple(currentMultiple, proposedMultiple))) {
    context.record("multiple_of_narrowed", current, proposed);
  }
  compareOptionalLimit(current, proposed, "minLength", "min_length_tightened", context);
  compareOptionalLimit(current, proposed, "maxLength", "max_length_tightened", context);
  if (Object.hasOwn(proposed, "pattern") && proposed.pattern !== current.pattern) {
    context.record("pattern_narrowed", current, proposed);
  }
  if (Object.hasOwn(proposed, "format") && proposed.format !== current.format) {
    context.record("format_narrowed", current, proposed);
  }

  const currentProperties = getProperties(current);
  const proposedProperties = getProperties(proposed);
  const currentRequired = getRequired(current);
  const proposedRequired = getRequired(proposed);
  const currentAdditional = additionalProperties(current);
  const proposedAdditional = additionalProperties(proposed);
  for (const property of Object.keys(currentProperties).sort()) {
    const propertyPath = `${context.path}/${property.replace(/~/g, "~0").replace(/\//g, "~1")}`;
    if (!Object.hasOwn(proposedProperties, property)) {
      if (proposedAdditional === false) {
        context.record("property_removed", currentProperties[property], null, propertyPath);
      } else if (proposedAdditional !== true) {
        compareSchema(
          currentProperties[property],
          proposedAdditional,
          comparisonContext(context.current, context.proposed, propertyPath, context.breaking, context.additive),
        );
      }
      continue;
    }
    compareSchema(
      currentProperties[property],
      proposedProperties[property],
      comparisonContext(context.current, context.proposed, propertyPath, context.breaking, context.additive),
    );
    if (!currentRequired.has(property) && proposedRequired.has(property)) {
      context.record("property_made_required", currentProperties[property], proposedProperties[property], propertyPath);
    }
  }
  for (const property of Object.keys(proposedProperties).sort()) {
    if (Object.hasOwn(currentProperties, property)) continue;
    const propertyPath = `${context.path}/${property.replace(/~/g, "~0").replace(/\//g, "~1")}`;
    if (proposedRequired.has(property) && !currentRequired.has(property)) {
      context.record("required_property_added", null, proposedProperties[property], propertyPath);
    } else {
      const priorBreakingCount = context.breaking.length;
      if (currentAdditional !== false) {
        compareSchema(
          currentAdditional === true ? {} : currentAdditional,
          proposedProperties[property],
          comparisonContext(context.current, context.proposed, propertyPath, context.breaking, context.additive),
        );
      }
      if (!proposedRequired.has(property) && context.breaking.length === priorBreakingCount) {
        context.additive.push({
          field_path: propertyPath,
          kind: "optional_property_added",
          message: `Optional property added: ${propertyPath}`,
        });
      }
    }
  }
  for (const property of [...proposedRequired].sort()) {
    if (currentRequired.has(property) || Object.hasOwn(proposedProperties, property)) continue;
    const propertyPath = `${context.path}/${property.replace(/~/g, "~0").replace(/\//g, "~1")}`;
    context.record(
      "required_property_added",
      Object.hasOwn(currentProperties, property) ? currentProperties[property] : currentAdditional,
      { required: true, contract: proposedAdditional },
      propertyPath,
    );
  }

  if (currentAdditional === true && proposedAdditional !== true) {
    context.record("additional_properties_narrowed", currentAdditional, proposedAdditional);
  } else if (currentAdditional !== false && proposedAdditional === false) {
    context.record("additional_properties_narrowed", currentAdditional, proposedAdditional);
  } else if (currentAdditional !== true && currentAdditional !== false && proposedAdditional !== true && proposedAdditional !== false) {
    compareSchema(
      currentAdditional,
      proposedAdditional,
      comparisonContext(context.current, context.proposed, `${context.path}/*`, context.breaking, context.additive),
    );
  }

  compareOptionalLimit(current, proposed, "minItems", "min_items_tightened", context);
  compareOptionalLimit(current, proposed, "maxItems", "max_items_tightened", context);
  if (proposed.uniqueItems === true && current.uniqueItems !== true) {
    context.record("unique_items_tightened", current, proposed);
  }
  const currentItems = getItems(current);
  const proposedItems = getItems(proposed);
  if (!currentItems && proposedItems) {
    context.record("array_items_narrowed", null, proposedItems, `${context.path}/*`);
  } else if (currentItems && proposedItems) {
    compareSchema(
      currentItems,
      proposedItems,
      comparisonContext(context.current, context.proposed, `${context.path}/*`, context.breaking, context.additive),
    );
  }
}

function isRequiredPath(normalized, pointer) {
  const tokens = pointerTokens(pointer, "policy required_fields entry");
  let schema = schemaAt(normalized.document, normalized);
  for (const token of tokens) {
    const properties = getProperties(schema);
    if (!Object.hasOwn(properties, token) || !getRequired(schema).has(token)) {
      return false;
    }
    schema = schemaAt(properties[token], normalized);
  }
  return true;
}

function comparePrerelease(current, proposed) {
  const max = Math.max(current.length, proposed.length);
  for (let index = 0; index < max; index += 1) {
    const left = current[index];
    const right = proposed[index];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (left === right) continue;
    const leftNumber = /^\d+$/.test(left);
    const rightNumber = /^\d+$/.test(right);
    if (leftNumber && rightNumber) {
      if (left.length !== right.length) return left.length < right.length ? -1 : 1;
      return compareStrings(left, right);
    }
    if (leftNumber) return -1;
    if (rightNumber) return 1;
    return left < right ? -1 : 1;
  }
  return 0;
}

function compareVersions(current, proposed) {
  for (const key of ["major", "minor", "patch"]) {
    if (current[key] !== proposed[key]) return current[key] < proposed[key] ? -1 : 1;
  }
  if (current.prerelease.length === 0 && proposed.prerelease.length === 0) return 0;
  if (current.prerelease.length === 0) return 1;
  if (proposed.prerelease.length === 0) return -1;
  return comparePrerelease(current.prerelease, proposed.prerelease);
}

function normalizePolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    throw refusal("compatibility policy must be an object");
  }
  if (typeof policy.breaking_allowed !== "boolean") {
    throw refusal("compatibility policy breaking_allowed must be a boolean");
  }
  if (!Array.isArray(policy.required_fields) || policy.required_fields.some((field) => typeof field !== "string")) {
    throw refusal("compatibility policy required_fields must be an array of JSON Pointers");
  }
  if (!new Set(["semver", "semver_minor_for_additive", "semver_major_for_breaking"]).has(policy.versioning_rule)) {
    throw refusal("compatibility policy versioning_rule is unsupported");
  }
  const requiredFields = [...new Set(policy.required_fields)].sort();
  requiredFields.forEach((field) => pointerTokens(field, "policy required_fields entry"));
  return {
    breaking_allowed: policy.breaking_allowed,
    required_fields: requiredFields,
    versioning_rule: policy.versioning_rule,
  };
}

function valueType(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number" && Number.isInteger(value)) return "integer";
  return typeof value;
}

function validationError(instancePath, schemaPath, keyword, message) {
  return { instance_path: instancePath, keyword, message, schema_path: schemaPath };
}

function validateSample(value, schemaValue, normalized, instanceTokens = [], schemaTokens = [], refs = new Set()) {
  let schema = schemaObject(schemaValue, pointerAt(schemaTokens));
  if (Object.hasOwn(schema, "$ref")) {
    if (refs.has(schema.$ref)) throw refusal(`recursive local $ref is unsupported: ${schema.$ref}`);
    const refTokens = schema.$ref.slice(2).split("/").map((token) => token.replace(/~1/g, "/").replace(/~0/g, "~"));
    return validateSample(value, normalized.resolveRef(schema.$ref), normalized, instanceTokens, refTokens, new Set([...refs, schema.$ref]));
  }
  const errors = [];
  const instancePath = dataPointer(instanceTokens);
  const schemaPath = pointerAt(schemaTokens);
  const acceptedTypes = typeSet(schema);
  if (!typeAllows(acceptedTypes, valueType(value))) {
    errors.push(validationError(instancePath, `${schemaPath}/type`, "type", `must be ${[...acceptedTypes].sort().join(" or ")}`));
    return errors;
  }
  const canonicalValue = canonicalJson(value);
  if (Object.hasOwn(schema, "const") && canonicalValue !== canonicalJson(schema.const)) {
    errors.push(validationError(instancePath, `${schemaPath}/const`, "const", "must equal the constant value"));
  }
  if (Object.hasOwn(schema, "enum") && !schema.enum.some((entry) => canonicalJson(entry) === canonicalValue)) {
    errors.push(validationError(instancePath, `${schemaPath}/enum`, "enum", "must equal an allowed value"));
  }
  if (typeof value === "number") {
    const lower = lowerBound(schema, normalized.dialect);
    const upper = upperBound(schema, normalized.dialect);
    if (lower && (value < lower.value || (lower.exclusive && value === lower.value))) {
      errors.push(validationError(instancePath, `${schemaPath}/${lower.keyword}`, lower.keyword, `must be ${lower.exclusive ? "greater than" : "at least"} ${lower.value}`));
    }
    if (upper && (value > upper.value || (upper.exclusive && value === upper.value))) {
      errors.push(validationError(instancePath, `${schemaPath}/${upper.keyword}`, upper.keyword, `must be ${upper.exclusive ? "less than" : "at most"} ${upper.value}`));
    }
    if (Object.hasOwn(schema, "multipleOf") && !isDecimalMultiple(value, schema.multipleOf)) {
      errors.push(validationError(instancePath, `${schemaPath}/multipleOf`, "multipleOf", `must be a multiple of ${schema.multipleOf}`));
    }
  }
  if (typeof value === "string") {
    const length = [...value].length;
    if (Object.hasOwn(schema, "minLength") && length < schema.minLength) {
      errors.push(validationError(instancePath, `${schemaPath}/minLength`, "minLength", `must have length at least ${schema.minLength}`));
    }
    if (Object.hasOwn(schema, "maxLength") && length > schema.maxLength) {
      errors.push(validationError(instancePath, `${schemaPath}/maxLength`, "maxLength", `must have length at most ${schema.maxLength}`));
    }
    if (Object.hasOwn(schema, "pattern") && !(new RegExp(schema.pattern, "u")).test(value)) {
      errors.push(validationError(instancePath, `${schemaPath}/pattern`, "pattern", "must match pattern"));
    }
  }
  if (Array.isArray(value)) {
    if (Object.hasOwn(schema, "minItems") && value.length < schema.minItems) errors.push(validationError(instancePath, `${schemaPath}/minItems`, "minItems", `must contain at least ${schema.minItems} items`));
    if (Object.hasOwn(schema, "maxItems") && value.length > schema.maxItems) errors.push(validationError(instancePath, `${schemaPath}/maxItems`, "maxItems", `must contain at most ${schema.maxItems} items`));
    if (schema.uniqueItems === true && new Set(value.map((item) => canonicalJson(item))).size !== value.length) errors.push(validationError(instancePath, `${schemaPath}/uniqueItems`, "uniqueItems", "must contain unique items"));
    const items = getItems(schema);
    if (items) value.forEach((item, index) => errors.push(...validateSample(item, items, normalized, [...instanceTokens, String(index)], [...schemaTokens, "items"], refs)));
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const properties = getProperties(schema);
    const required = getRequired(schema);
    for (const property of [...required].sort()) {
      if (!Object.hasOwn(value, property)) errors.push(validationError(dataPointer([...instanceTokens, property]), `${schemaPath}/required`, "required", "is required"));
    }
    for (const property of Object.keys(value).sort()) {
      if (Object.hasOwn(properties, property)) {
        errors.push(...validateSample(value[property], properties[property], normalized, [...instanceTokens, property], [...schemaTokens, "properties", property], refs));
      } else {
        const additional = additionalProperties(schema);
        if (additional === false) errors.push(validationError(dataPointer([...instanceTokens, property]), `${schemaPath}/additionalProperties`, "additionalProperties", "is not allowed"));
        if (additional !== true && additional !== false) errors.push(...validateSample(value[property], additional, normalized, [...instanceTokens, property], [...schemaTokens, "additionalProperties"], refs));
      }
    }
  }
  return errors;
}

function refusalPacket(compatibility, validationResults, migrationNotes, proposedSchemaDigest) {
  return {
    compatibility,
    validation_results: validationResults,
    migration_notes: migrationNotes,
    proposed_schema_digest: proposedSchemaDigest,
    storage_event: null,
    stored_version_ref: null,
  };
}

function initialRefusalPacket(proposedSchema) {
  let proposedSchemaDigest = null;
  try {
    proposedSchemaDigest = canonicalDigest(proposedSchema);
  } catch {
    proposedSchemaDigest = null;
  }
  return refusalPacket({
    compatible: false,
    breaking_changes: [],
    additive_changes: [],
    unsupported_paths: [],
    verdict_digest: null,
  }, [], [], proposedSchemaDigest);
}

export function evaluateCompatibility({ currentSchema, proposedSchema, samplePayloads, policy } = {}) {
  const initialPacket = initialRefusalPacket(proposedSchema);
  const diagnose = (operation) => {
    try {
      return operation();
    } catch (error) {
      if (isSchemaGuardRefusal(error) && !error.packet) {
        const isUnsupported = error.message.startsWith("Schema Guard refused: unsupported schema ")
          || error.message.startsWith("Schema Guard refused: unsupported $ref siblings ");
        const unsupportedPath = / at (#[^\s]+)$/u.exec(error.message);
        if (isUnsupported && unsupportedPath) initialPacket.compatibility.unsupported_paths = [unsupportedPath[1]];
        error.packet = initialPacket;
      }
      throw error;
    }
  };
  const current = diagnose(() => normalizeSchema(currentSchema, "current"));
  const proposed = diagnose(() => normalizeSchema(proposedSchema, "proposed"));
  diagnose(() => validateSchemaSurface(current.document, current));
  diagnose(() => validateSchemaSurface(proposed.document, proposed));
  if (current.title !== proposed.title) throw refusal("current and proposed schema titles must match", initialPacket);
  if (!Array.isArray(samplePayloads) || samplePayloads.length === 0) throw refusal("at least one sample payload is required", initialPacket);
  const normalizedPolicy = diagnose(() => normalizePolicy(policy));
  const proposedSchemaDigest = diagnose(() => canonicalDigest(proposed.document));
  const currentSchemaDigest = diagnose(() => canonicalDigest(current.document));
  const breaking = [];
  const additive = [];
  diagnose(() => compareSchema(current.document, proposed.document, comparisonContext(current, proposed, "", breaking, additive)));
  for (const field of normalizedPolicy.required_fields) {
    if (!diagnose(() => isRequiredPath(current, field))) throw refusal(`current schema does not designate policy required field ${field}`, initialPacket);
    if (!isRequiredPath(proposed, field)) {
      breaking.push({
        field_path: field,
        old_contract: { required: true },
        new_contract: { required: false },
        policy_rule: "required_field_demoted",
      });
    }
  }
  breaking.sort((left, right) => {
    const ruleOrder = BREAKING_RULE_ORDER.indexOf(left.policy_rule) - BREAKING_RULE_ORDER.indexOf(right.policy_rule);
    return ruleOrder || compareStrings(left.field_path, right.field_path) || compareStrings(left.policy_rule, right.policy_rule);
  });
  additive.sort((left, right) => compareStrings(left.field_path, right.field_path));

  const validationResults = samplePayloads.map((payload, index) => diagnose(() => {
    const currentErrors = validateSample(payload, current.document, current);
    const proposedErrors = validateSample(payload, proposed.document, proposed);
    return {
      sample_index: index,
      current: { valid: currentErrors.length === 0, errors: currentErrors },
      proposed: { valid: proposedErrors.length === 0, errors: proposedErrors },
      baseline_anomaly: currentErrors.length > 0,
    };
  }));
  const compatibilityBase = {
    compatible: breaking.length === 0,
    breaking_changes: breaking,
    additive_changes: additive,
    policy: normalizedPolicy,
    current_schema: { dialect: current.dialect, title: current.title, version: current.version },
    proposed_schema: { dialect: proposed.dialect, title: proposed.title, version: proposed.version },
  };
  const verdictDigest = canonicalDigest({ compatibility: compatibilityBase, validation_results: validationResults });
  const compatibility = { ...compatibilityBase, verdict_digest: verdictDigest };
  const packet = refusalPacket(compatibility, validationResults, additive, proposedSchemaDigest);
  if (!validationResults.some((result) => result.current.valid)) {
    throw refusal("sample payloads provide no valid current-schema coverage", packet);
  }
  if (validationResults.some((result) => result.current.valid && !result.proposed.valid)) {
    throw refusal("proposed schema rejects a current-valid sample payload", packet);
  }
  if (compareVersions(current.version_parts, proposed.version_parts) >= 0) {
    throw refusal("proposed schema version must strictly increase", packet);
  }
  if (breaking.length > 0) {
    if (!normalizedPolicy.breaking_allowed) throw refusal("breaking schema change", packet);
    if (normalizedPolicy.versioning_rule !== "semver_major_for_breaking" || proposed.version_parts.major <= current.version_parts.major) {
      throw refusal("breaking changes require a major version increase", packet);
    }
    return packet;
  }
  if (normalizedPolicy.versioning_rule === "semver_minor_for_additive" && additive.length > 0
    && (proposed.version_parts.major !== current.version_parts.major || proposed.version_parts.minor <= current.version_parts.minor)) {
    throw refusal("additive changes require a same-major minor version increase", packet);
  }
  const eventBase = {
    aggregate_id: current.title,
    event_type: "schema_guard.version_recorded.v1",
    idempotency_key: `schema-guard:${current.title}:${proposed.version}:${currentSchemaDigest}:${proposedSchemaDigest}:${verdictDigest}`,
    policy: normalizedPolicy,
    proposed_schema: canonicalClone(proposed.document),
    proposed_schema_digest: proposedSchemaDigest,
    schema_name: current.title,
    source_schema_digest: currentSchemaDigest,
    validation_summary: {
      current_valid_samples: validationResults.filter((result) => result.current.valid).length,
      proposed_valid_samples: validationResults.filter((result) => result.proposed.valid).length,
      samples: validationResults.length,
    },
    verdict_digest: verdictDigest,
    version: proposed.version,
  };
  const storageEvent = { ...eventBase, event_digest: canonicalDigest(eventBase) };
  return {
    ...packet,
    storage_event: storageEvent,
  };
}
