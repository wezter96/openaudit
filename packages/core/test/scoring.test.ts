import { describe, expect, test } from "bun:test";

import type { AuditorResult, Finding, Severity } from "../src/model";
import { filterFindings, gradeFor, scoreFor, summarize } from "../src/scoring";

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

const result = (
	auditor: string,
	findings: Finding[],
	over: Partial<AuditorResult> = {},
): AuditorResult => ({
	auditor,
	title: auditor,
	engine: "builtin",
	categories: ["security"],
	status: findings.length ? "failed" : "passed",
	durationMs: 1,
	findings,
	...over,
});

const weighted = (severity: Severity): Finding =>
	finding({ severity, fingerprint: severity });

describe("scoreFor", () => {
	test("decays with the documented penalties and ignores info", () => {
		expect(scoreFor([])).toBe(100);
		expect(scoreFor([weighted("critical")])).toBe(50);
		expect(scoreFor([weighted("high")])).toBe(73);
		expect(scoreFor([weighted("medium")])).toBe(89);
		expect(scoreFor(Array.from({ length: 10 }, () => weighted("low")))).toBe(
			80,
		);
		expect(scoreFor([weighted("info"), weighted("high")])).toBe(73);
	});
});

describe("gradeFor", () => {
	test("uses the grade boundaries", () => {
		expect(gradeFor(100)).toBe("A");
		expect(gradeFor(90)).toBe("A");
		expect(gradeFor(89)).toBe("B");
		expect(gradeFor(80)).toBe("B");
		expect(gradeFor(79)).toBe("C");
		expect(gradeFor(70)).toBe("C");
		expect(gradeFor(69)).toBe("D");
		expect(gradeFor(50)).toBe("D");
		expect(gradeFor(49)).toBe("F");
	});
});

describe("summarize", () => {
	test("scores a duplicate once and skips categories nobody examined", () => {
		const primary = finding({
			severity: "critical",
			fingerprint: "kept",
			auditor: "code.gitleaks",
		});
		const duplicate = finding({
			severity: "critical",
			fingerprint: "copy",
			auditor: "code.secrets",
			duplicateOf: "kept",
		});
		const summary = summarize([
			result("code.gitleaks", [primary]),
			result("code.secrets", [duplicate]),
			result("code.seo", [], {
				categories: ["seo"],
				status: "skipped",
			}),
			result("web.a11y", [], { categories: ["accessibility"] }),
		]);
		expect(summary.counts).toMatchObject({ critical: 1, high: 0 });
		expect(summary.categories.map((c) => c.category)).toEqual([
			"security",
			"accessibility",
		]);
		// 50 for the critical and 100 for the empty accessibility pass.
		expect(summary.score).toBe(75);
		expect(summary.grade).toBe("C");
		expect(summary.auditors).toEqual({
			passed: 1,
			failed: 2,
			skipped: 1,
			error: 0,
		});
	});

	test("an empty run scores 100", () => {
		expect(summarize([])).toMatchObject({ score: 100, grade: "A" });
	});
});

describe("filterFindings", () => {
	test("promotes a duplicate when the kept finding is removed", () => {
		const kept = finding({
			severity: "critical",
			auditor: "code.gitleaks",
			fingerprint: "kept",
			tags: ["cwe-798", "secrets"],
			location: { file: "src/a.ts", line: 3 },
		});
		const copy = finding({
			auditor: "code.secrets",
			fingerprint: "copy",
			tags: ["cwe-798", "secrets"],
			location: { file: "src/a.ts", line: 3 },
			duplicateOf: "kept",
		});
		const { results, summary } = filterFindings(
			[result("code.gitleaks", [kept]), result("code.secrets", [copy])],
			(f) => f.fingerprint !== "kept",
		);
		const left = results.flatMap((r) => r.findings);
		expect(left).toHaveLength(1);
		expect(left[0]?.fingerprint).toBe("copy");
		expect(left[0]?.duplicateOf).toBeUndefined();
		expect(summary.counts.high).toBe(1);
		expect(results[0]?.status).toBe("passed");
		expect(results[1]?.status).toBe("failed");
	});

	test("info-only results pass, and an error stays an error", () => {
		const info = finding({ severity: "info", fingerprint: "i" });
		const gone = finding({ fingerprint: "gone" });
		const { results } = filterFindings(
			[
				result("code.x", [info, gone]),
				result("code.y", [gone], { status: "error", message: "boom" }),
			],
			(f) => f.fingerprint !== "gone",
		);
		expect(results[0]).toMatchObject({ status: "passed", findings: [info] });
		expect(results[1]).toMatchObject({ status: "error", findings: [] });
	});
});
