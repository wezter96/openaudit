import { describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	type AuditFlags,
	auditSettings,
	parseHeaders,
	readBaseline,
	splitList,
	UsageError,
} from "../src/audit-flags";
import type { Config, LoadedConfig } from "../src/config";

const flags = (over: Partial<AuditFlags> = {}): AuditFlags => ({
	target: ".",
	format: [],
	only: [],
	exclude: [],
	category: [],
	header: [],
	offline: false,
	browser: false,
	agentic: false,
	ai: false,
	json: false,
	quiet: false,
	verbose: false,
	...over,
});

const loaded = (config: Config = {}, trusted = true): LoadedConfig => ({
	config,
	trusted,
	ignored: [],
});

const usage = (fn: () => unknown): string => {
	try {
		fn();
	} catch (error) {
		expect(error).toBeInstanceOf(UsageError);
		return (error as UsageError).message;
	}
	throw new Error("expected a UsageError");
};

describe("splitList", () => {
	test("splits, trims and drops empty pieces", () => {
		expect(splitList(["json, sarif", " html ", ",,", ""])).toEqual([
			"json",
			"sarif",
			"html",
		]);
	});
});

describe("parseHeaders", () => {
	test("keeps the value after the first colon", () => {
		expect(parseHeaders(["Cookie: session=abc", "X-Token:  a:b "])).toEqual({
			Cookie: "session=abc",
			"X-Token": "a:b",
		});
	});

	test("rejects a header that has no name", () => {
		expect(usage(() => parseHeaders([": nope"]))).toContain("Invalid --header");
		expect(usage(() => parseHeaders(["Bad Name: x"]))).toContain(
			"Invalid --header",
		);
		expect(usage(() => parseHeaders(["no-colon"]))).toContain(
			"Invalid --header",
		);
	});

	test("the last value wins when a name is repeated", () => {
		expect(
			parseHeaders(["Accept: text/plain", "Accept: application/json"]),
		).toEqual({
			Accept: "application/json",
		});
	});
});

describe("readBaseline", () => {
	test("collects string fingerprints and skips anything else", async () => {
		const dir = await mkdtemp(join(tmpdir(), "openaudit-baseline-"));
		const path = join(dir, "report.json");
		try {
			await writeFile(
				path,
				JSON.stringify({
					results: [
						{ findings: [{ fingerprint: "abc" }, { fingerprint: 1 }, {}] },
						{ findings: [{ fingerprint: "def" }] },
						{},
					],
				}),
			);
			expect(await readBaseline(path)).toEqual(["abc", "def"]);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	test("rejects a missing file, non-JSON and a file that is not a report", async () => {
		const dir = await mkdtemp(join(tmpdir(), "openaudit-baseline-"));
		try {
			await expect(readBaseline(join(dir, "missing.json"))).rejects.toThrow(
				/Baseline not found/,
			);
			const bad = join(dir, "bad.json");
			await writeFile(bad, "{");
			await expect(readBaseline(bad)).rejects.toThrow(/not valid JSON/);
			const other = join(dir, "other.json");
			await writeFile(other, JSON.stringify({ ok: true }));
			await expect(readBaseline(other)).rejects.toThrow(/not an openaudit/);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});

describe("auditSettings", () => {
	test("defaults to terminal, dedupes formats and requires --out for several", () => {
		expect(auditSettings(flags(), loaded()).formats).toEqual(["terminal"]);
		expect(
			auditSettings(flags({ format: ["json", "json"] }), loaded()).formats,
		).toEqual(["json"]);
		expect(
			auditSettings(flags({ json: true, format: ["sarif"] }), loaded()).formats,
		).toEqual(["json"]);
		expect(
			usage(() => auditSettings(flags({ format: ["pdf"] }), loaded())),
		).toContain('Unknown format "pdf"');
		expect(
			usage(() => auditSettings(flags({ format: ["json", "html"] }), loaded())),
		).toContain("Several formats need --out");
		expect(
			auditSettings(
				flags({ format: ["json", "html"], out: "reports" }),
				loaded(),
			).formats,
		).toEqual(["json", "html"]);
	});

	test("an untrusted config can only narrow, and flags replace its selection", () => {
		const config: Config = {
			only: ["code.secrets"],
			exclude: ["code.eol"],
			categories: ["security"],
			failOn: "high",
			options: { maxPages: 4, concurrency: 2 },
		};
		const untrusted = auditSettings(flags(), loaded(config, false));
		expect(untrusted.selection).toEqual({
			only: [],
			narrow: ["code.secrets"],
			exclude: ["code.eol"],
			categories: ["security"],
		});
		expect(untrusted.failOn).toBe("high");
		expect(untrusted.maxPages).toBe(4);
		expect(untrusted.concurrency).toBe(2);

		const overridden = auditSettings(
			flags({
				only: ["web.headers,web.tls"],
				exclude: ["code.secrets"],
				category: ["privacy"],
				failOn: "none",
				maxPages: 1,
			}),
			loaded(config, false),
		);
		expect(overridden.selection.only).toEqual(["web.headers", "web.tls"]);
		expect(overridden.selection.exclude).toEqual(["code.eol", "code.secrets"]);
		expect(overridden.selection.categories).toEqual(["privacy"]);
		expect(overridden.failOn).toBeUndefined();
		expect(overridden.maxPages).toBe(1);
	});

	test("a trusted config's only applies when --only is absent", () => {
		const config: Config = { only: ["code.licenses"] };
		expect(auditSettings(flags(), loaded(config)).selection.only).toEqual([
			"code.licenses",
		]);
		expect(auditSettings(flags(), loaded(config)).selection.narrow).toEqual([]);
		expect(
			auditSettings(flags({ only: ["code.hygiene"] }), loaded(config)).selection
				.only,
		).toEqual(["code.hygiene"]);
	});

	test("rejects a bad gate, category or count", () => {
		expect(
			usage(() => auditSettings(flags({ failOn: "severe" }), loaded())),
		).toContain("Invalid --fail-on");
		expect(
			usage(() => auditSettings(flags({ category: ["speed"] }), loaded())),
		).toContain('Unknown category "speed"');
		expect(
			usage(() => auditSettings(flags(), loaded({ options: { maxPages: 0 } }))),
		).toContain("--max-pages must be a positive integer");
		expect(
			usage(() =>
				auditSettings(flags(), loaded({ options: { concurrency: 1.5 } })),
			),
		).toContain("--concurrency must be a positive integer");
	});
});
