import { Schema } from "effect";

import { isJsonObject, type JsonObject, type JsonValue } from "../json";
import { Report } from "../model";

/**
 * Effect emits the schema of its JSON codec, which also accepts `null` for
 * optional keys and `"NaN"`/`"Infinity"` strings for numbers. Reports never
 * contain either, so collapse those unions for a schema agents can read.
 */
const simplify = (node: JsonValue): JsonValue => {
	if (Array.isArray(node)) return node.map(simplify);
	if (!isJsonObject(node)) return node;
	const only = soleVariant(node);
	if (only) {
		const { anyOf: _, ...rest } = node;
		return simplify({ ...rest, ...only });
	}
	const out: Record<string, JsonValue> = {};
	for (const [k, v] of Object.entries(node)) {
		if (v !== undefined) out[k] = simplify(v);
	}
	return out;
};

const NON_FINITE = ["NaN", "Infinity", "-Infinity"];

/** The `"NaN"`/`"Infinity"` string enum Effect adds to number schemas. */
const isNonFiniteEnum = (s: JsonObject): boolean =>
	s.type === "string" &&
	Array.isArray(s.enum) &&
	s.enum.every((v) => NON_FINITE.includes(String(v)));

const isCodecNoise = (s: JsonValue): boolean =>
	isJsonObject(s) && (s.type === "null" || isNonFiniteEnum(s));

/** The one object variant of `anyOf` left once the codec noise is dropped. */
const soleVariant = (node: JsonObject): JsonObject | undefined => {
	const anyOf = node.anyOf;
	if (!Array.isArray(anyOf)) return undefined;
	const kept = anyOf.filter((s) => !isCodecNoise(s));
	const only = kept.length === 1 ? kept[0] : undefined;
	return only !== undefined && isJsonObject(only) ? only : undefined;
};

/** Standalone, simplified JSON Schema (draft 2020-12) for an Effect schema. */
export const jsonSchemaOf = (
	schema: Parameters<typeof Schema.toJsonSchemaDocument>[0],
	meta: { readonly $id?: string; readonly title?: string } = {},
): JsonObject => {
	const doc = Schema.toJsonSchemaDocument(schema);
	// SAFETY: Effect's JSON schema document produces plain JSON structures.
	const defs = doc.definitions as JsonValue;
	// SAFETY: Effect's root JSON schema object is always a JSON object.
	const root = simplify(doc.schema as JsonValue);
	return {
		$schema: "https://json-schema.org/draft/2020-12/schema",
		...meta,
		...(isJsonObject(root) ? root : {}),
		...(isJsonObject(defs) && Object.keys(defs).length
			? { $defs: simplify(defs) }
			: {}),
	};
};

/** JSON Schema of the report that `--json` / `run_audit` emit. */
export const reportJsonSchema = (): JsonObject =>
	jsonSchemaOf(Report, {
		$id: "https://openaudit.se/schema/report-v1.json",
		title: "openaudit report",
	});
