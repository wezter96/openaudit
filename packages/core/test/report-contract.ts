import { expect, test } from "bun:test";
import { Schema } from "effect";
import { Report, Suppression, SuppressionEntry } from "../src/model";

const original = await Bun.file(
	new URL("../../badge/test/fixtures/self-audit.json", import.meta.url),
).json();
const entry = {
	kind: "rule",
	value: "example/*",
	reason: "fixture",
	until: "2026-01-01",
};
const suppression = {
	source: "test",
	rules: 2,
	paths: 0,
	fingerprints: 0,
	entries: [{ ...entry, count: 2 }],
	expired: [{ ...entry, kind: "path", value: "generated/**" }],
};
const extended = {
	...original,
	diff: { base: "main", changedFiles: 1 },
	suppressed: [suppression],
	ai: { model: "test", summary: "test", priorities: [] },
};

export function checkReportContract(schema: {
	parse(input: unknown): unknown;
}) {
	test("preserves old and extended v1 reports including optional fields", () => {
		for (const input of [original, extended]) {
			expect(Schema.is(Report)(input)).toBe(true);
			expect(schema.parse(input)).toStrictEqual(input);
		}
	});
	test("fixture covers optional report and suppression keys", () => {
		for (const [sample, fields] of [
			[extended, Report.fields],
			[suppression, Suppression.fields],
			[entry, SuppressionEntry.fields],
		] as const) {
			expect(Object.keys(sample).sort()).toEqual(Object.keys(fields).sort());
		}
	});
	test("rejects malformed report metadata", () => {
		for (const input of [
			{ ...extended, schemaVersion: "2" },
			{ ...extended, diff: { base: "main" } },
			{ ...extended, suppressed: [{ ...suppression, entries: [entry] }] },
			{
				...extended,
				suppressed: [
					{ ...suppression, expired: [{ ...entry, kind: "unknown" }] },
				],
			},
		]) {
			expect(Schema.is(Report)(input)).toBe(false);
			expect(() => schema.parse(input)).toThrow();
		}
	});
}
