import { describe, expect, test } from "bun:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AuditorResult, Finding, Report } from "@openaudit/core";
import { summarize } from "@openaudit/core";

import type { AuditFlags, AuditSettings } from "../src/audit-flags";
import {
	discloseSuppressions,
	EXIT,
	exitCode,
	type Finished,
	type Io,
	writeOutput,
} from "../src/audit-output";

const finding = (over: Partial<Finding> = {}): Finding => ({
	ruleId: "code.x/rule",
	title: "t",
	severity: "high",
	category: "security",
	message: "m",
	auditor: "code.x",
	fingerprint: "fp",
	...over,
});

const reportOf = (
	findings: Finding[],
	status: AuditorResult["status"] = "failed",
): Report => {
	const results: AuditorResult[] = [
		{
			auditor: "code.x",
			title: "X",
			engine: "builtin",
			categories: ["security"],
			status,
			durationMs: 1,
			findings,
			...(status === "error" ? { message: "boom" } : {}),
		},
	];
	return {
		schemaVersion: "1",
		tool: { name: "openaudit", version: "0.0.0" },
		target: {
			input: ".",
			type: "directory",
			kinds: ["codebase"],
			technologies: [],
		},
		startedAt: "2026-01-01T00:00:00.000Z",
		finishedAt: "2026-01-01T00:00:01.000Z",
		durationMs: 1,
		summary: summarize(results),
		results,
	};
};

const capture = (): Io & { out: string[]; err: string[] } => {
	const out: string[] = [];
	const err: string[] = [];
	return {
		out,
		err,
		cwd: ".",
		stdout: (text) => {
			out.push(text);
		},
		stderr: (text) => {
			err.push(text);
		},
		stderrIsTTY: false,
	};
};

type FinishedInput = Omit<Partial<Finished>, "flags"> & {
	readonly flags?: Partial<AuditFlags>;
};

const finished = (over: FinishedInput = {}): Finished => {
	const io = over.io ?? capture();
	const report = over.report ?? reportOf([finding()]);
	const flags: AuditFlags = {
		target: ".",
		format: ["terminal"],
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
		...over.flags,
	};
	const settings: AuditSettings = {
		formats: ["terminal"],
		selection: { only: [], narrow: [], exclude: [], categories: [] },
		...over.settings,
	};
	return {
		report,
		suppressed: over.suppressed ?? [],
		flags,
		io,
		settings,
	};
};

describe("exitCode", () => {
	test("stays 0 without a gate, and ignores duplicates and lesser findings", () => {
		const open = finished({
			settings: {
				formats: ["terminal"],
				selection: { only: [], narrow: [], exclude: [], categories: [] },
			},
		});
		expect(exitCode(open)).toBe(EXIT.ok);

		const below = finished({
			report: reportOf([finding({ severity: "low" })]),
			settings: {
				formats: ["json"],
				selection: { only: [], narrow: [], exclude: [], categories: [] },
				failOn: "high",
			},
		});
		expect(exitCode(below)).toBe(EXIT.ok);

		const io = capture();
		const gated = finished({
			io,
			report: reportOf([
				finding({ fingerprint: "kept", severity: "high" }),
				finding({
					fingerprint: "copy",
					severity: "critical",
					duplicateOf: "kept",
				}),
			]),
			settings: {
				formats: ["terminal"],
				selection: { only: [], narrow: [], exclude: [], categories: [] },
				failOn: "high",
			},
		});
		expect(exitCode(gated)).toBe(EXIT.findings);
		expect(io.err.join("")).toContain('1 finding(s) at or above "high"');
	});

	test("an auditor error fails the gate unless --allow-errors", () => {
		const io = capture();
		const errored = finished({
			io,
			report: reportOf([], "error"),
			settings: {
				formats: ["terminal"],
				selection: { only: [], narrow: [], exclude: [], categories: [] },
				failOn: "high",
			},
		});
		expect(exitCode(errored)).toBe(EXIT.incomplete);
		expect(io.err.join("")).toContain("exit 3");
		expect(io.err.join("")).toContain("code.x");

		const allowedIo = capture();
		const allowed = finished({
			io: allowedIo,
			flags: { allowErrors: true },
			report: reportOf([], "error"),
			settings: {
				formats: ["terminal"],
				selection: { only: [], narrow: [], exclude: [], categories: [] },
				failOn: "high",
			},
		});
		expect(exitCode(allowed)).toBe(EXIT.ok);
		expect(allowedIo.err).toEqual([]);
	});

	test("json and quiet still exit 1 without an explanation", () => {
		for (const extra of [{ json: true }, { quiet: true }]) {
			const io = capture();
			const code = exitCode(
				finished({
					io,
					flags: extra,
					settings: {
						formats: ["json"],
						selection: { only: [], narrow: [], exclude: [], categories: [] },
						failOn: "info",
					},
					report: reportOf([finding({ severity: "info" })]),
				}),
			);
			expect(code).toBe(EXIT.findings);
			expect(io.err).toEqual([]);
		}
	});
});

describe("discloseSuppressions", () => {
	const suppressed = [
		{
			source: "openaudit.config.json",
			rules: 2,
			paths: 0,
			fingerprints: 0,
		},
	];

	test("machine formats say so on stderr, and a terminal report does not repeat it", () => {
		const sarif = capture();
		discloseSuppressions(
			finished({
				io: sarif,
				suppressed,
				settings: {
					formats: ["sarif"],
					selection: { only: [], narrow: [], exclude: [], categories: [] },
				},
			}),
		);
		expect(sarif.err.join("")).toContain(
			"2 findings suppressed by openaudit.config.json",
		);

		const terminal = capture();
		discloseSuppressions(finished({ io: terminal, suppressed }));
		expect(terminal.err).toEqual([]);
	});

	test("quiet says nothing", () => {
		const io = capture();
		discloseSuppressions(
			finished({
				io,
				suppressed,
				flags: { quiet: true },
				settings: {
					formats: ["csv"],
					selection: { only: [], narrow: [], exclude: [], categories: [] },
				},
			}),
		);
		expect(io.err).toEqual([]);
	});
});

describe("writeOutput", () => {
	test("writes one file per format and a terminal summary", async () => {
		const dir = await mkdtemp(join(tmpdir(), "openaudit-out-"));
		const io = { ...capture(), cwd: dir };
		try {
			await writeOutput(
				finished({
					io,
					flags: { out: "reports", quiet: false },
					settings: {
						formats: ["json", "csv"],
						selection: { only: [], narrow: [], exclude: [], categories: [] },
					},
				}),
			);
			const json = await readFile(
				join(dir, "reports", "openaudit-report.json"),
				"utf8",
			);
			expect(JSON.parse(json).schemaVersion).toBe("1");
			expect(
				await readFile(join(dir, "reports", "openaudit-report.csv"), "utf8"),
			).toContain("severity,category");
			expect(io.err.join("")).toContain("openaudit-report.json");
			expect(io.out.join("")).toContain("Score 73/100");
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});

	test("--json with --out prints JSON and no wrote-lines", async () => {
		const dir = await mkdtemp(join(tmpdir(), "openaudit-out-"));
		const io = { ...capture(), cwd: dir };
		try {
			await writeOutput(
				finished({
					io,
					flags: { out: "reports", json: true },
					settings: {
						formats: ["json"],
						selection: { only: [], narrow: [], exclude: [], categories: [] },
					},
				}),
			);
			expect(JSON.parse(io.out.join("")).schemaVersion).toBe("1");
			expect(io.err).toEqual([]);
		} finally {
			await rm(dir, { recursive: true, force: true });
		}
	});
});
