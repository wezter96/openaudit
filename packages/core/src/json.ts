/** Canonical JSON data types for parsed external payloads and tool reports. */

export type JsonScalar = string | number | boolean | null;
export type JsonValue = JsonScalar | ReadonlyArray<JsonValue> | JsonObject;

export interface JsonObject {
	readonly [key: string]: JsonValue | undefined;
}

/** True when `value` is a plain JSON object (non-null, non-array object). */
export const isJsonObject = (value: unknown): value is JsonObject =>
	typeof value === "object" && value !== null && !Array.isArray(value);

/** Read an own property from a `JsonObject`. */
export const readJsonProperty = (
	obj: JsonObject,
	key: string,
): JsonValue | undefined => (Object.hasOwn(obj, key) ? obj[key] : undefined);

/**
 * Parse a JSON text payload at an I/O boundary into a typed `JsonValue`.
 * Throws `SyntaxError` on invalid JSON.
 */
export const parseJsonValue = (text: string): JsonValue => {
	// SAFETY: JSON.parse always returns a JsonValue (primitive, array, or plain object) or throws.
	return JSON.parse(text) as JsonValue;
};
