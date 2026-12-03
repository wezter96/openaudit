import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { cppcheck, parseCppcheckOutput } from "../src/codebase/lint-langs/cpp";
import {
	dartAnalyze,
	parseDartAnalyzeOutput,
} from "../src/codebase/lint-langs/dart";
import { detekt, parseDetektSarif } from "../src/codebase/lint-langs/kotlin";
import {
	parseSwiftLintReport,
	swiftlint,
} from "../src/codebase/lint-langs/swift";
import { parseSobelowReport, sobelow } from "../src/codebase/sobelow";
import {
	dotnetAudit,
	parseDotnetAuditReport,
} from "../src/codebase/supply-chain/dotnet";
import {
	cargoDeny,
	cargoGeiger,
	parseCargoDenyReport,
	parseCargoGeigerReport,
} from "../src/codebase/supply-chain/rust";
import { runAuditor } from "./helpers";

const tmps: string[] = [];
const emptyDir = () => {
	const dir = mkdtempSync(join(tmpdir(), "openaudit-polyglot-"));
	tmps.push(dir);
	writeFileSync(join(dir, "README.md"), "# empty\n");
	return dir;
};
afterAll(() => {
	for (const d of tmps) rmSync(d, { recursive: true, force: true });
});

describe("code.dart-analyze", () => {
	test("parses dart analyze --format=machine lines", () => {
		const out = [
			"ERROR|COMPILE_TIME_ERROR|UNDEFINED_IDENTIFIER|/repo/lib/main.dart|12|5|3|Undefined name 'foo'.",
			"WARNING|STATIC_WARNING|DEAD_CODE|/repo/lib/main.dart|20|3|10|Dead code.",
			"INFO|LINT|AVOID_PRINT|/repo/lib/main.dart|5|3|5|Don't invoke 'print' in production code.",
			"INFO|LINT|IGNORED|/outside/other.dart|1|1|1|Outside workspace.",
		].join("\n");
		const findings = parseDartAnalyzeOutput(out, "/repo");
		expect(findings.map((f) => [f.ruleId, f.severity, f.location])).toEqual([
			[
				"code.dart-analyze/undefined-identifier",
				"high",
				{ file: "lib/main.dart", line: 12, column: 5 },
			],
			[
				"code.dart-analyze/dead-code",
				"medium",
				{ file: "lib/main.dart", line: 20, column: 3 },
			],
			[
				"code.dart-analyze/avoid-print",
				"info",
				{ file: "lib/main.dart", line: 5, column: 3 },
			],
		]);
	});

	test("skips when no pubspec.yaml exists", async () => {
		const report = await runAuditor(dartAnalyze, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.swiftlint", () => {
	test("parses swiftlint lint --reporter json", () => {
		const recorded = [
			{
				character: 10,
				file: "/repo/Sources/App.swift",
				line: 14,
				reason: "Force casts should be avoided",
				rule_id: "force_cast",
				severity: "Error",
				type: "Force Cast",
			},
			{
				character: 1,
				file: "/repo/Sources/App.swift",
				line: 30,
				reason: "Line should be 120 characters or less",
				rule_id: "line_length",
				severity: "Warning",
				type: "Line Length",
			},
		];
		const findings = parseSwiftLintReport(recorded, "/repo");
		expect(findings.map((f) => [f.ruleId, f.severity, f.category])).toEqual([
			["code.swiftlint/force-cast", "high", "reliability"],
			["code.swiftlint/line-length", "low", "maintainability"],
		]);
		expect(findings[0]?.location).toEqual({
			file: "Sources/App.swift",
			line: 14,
			column: 10,
		});
	});

	test("skips when no Swift files exist", async () => {
		const report = await runAuditor(swiftlint, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.detekt", () => {
	test("parses detekt SARIF output", () => {
		const sarif = {
			version: "2.1.0",
			runs: [
				{
					results: [
						{
							ruleId: "detekt.potential-bugs.UnsafeCast",
							level: "error",
							message: { text: "Unsafe cast detected." },
							locations: [
								{
									physicalLocation: {
										artifactLocation: { uri: "file:///repo/src/Main.kt" },
										region: { startLine: 8, startColumn: 12 },
									},
								},
							],
						},
						{
							ruleId: "detekt.performance.SpreadOperator",
							level: "warning",
							message: { text: "Avoid spread operator in hot loops." },
							locations: [
								{
									physicalLocation: {
										artifactLocation: { uri: "src/Main.kt" },
										region: { startLine: 22, startColumn: 4 },
									},
								},
							],
						},
					],
				},
			],
		};
		const findings = parseDetektSarif(sarif, "/repo");
		expect(findings.map((f) => [f.ruleId, f.severity, f.category])).toEqual([
			["code.detekt/unsafe-cast", "medium", "reliability"],
			["code.detekt/spread-operator", "low", "performance"],
		]);
		expect(findings[0]?.location).toEqual({
			file: "src/Main.kt",
			line: 8,
			column: 12,
		});
	});

	test("skips when no Kotlin files exist", async () => {
		const report = await runAuditor(detekt, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.cppcheck", () => {
	test("parses cppcheck templated output with CWE mapping", () => {
		const sep = "\u001f";
		const stderr = [
			`/repo/src/buf.c${sep}42${sep}5${sep}error${sep}arrayIndexOutOfBounds${sep}788${sep}Array 'a[10]' accessed at index 10, which is out of bounds.`,
			`/repo/src/buf.c${sep}10${sep}1${sep}performance${sep}passedByValue${sep}0${sep}Function parameter 's' should be passed by const reference.`,
			`/repo/src/buf.c${sep}1${sep}0${sep}information${sep}missingIncludeSystem${sep}0${sep}Include file not found.`,
		].join("\n");
		const findings = parseCppcheckOutput(stderr, "/repo");
		expect(findings.map((f) => [f.ruleId, f.severity, f.category])).toEqual([
			["code.cppcheck/array-index-out-of-bounds", "high", "security"],
			["code.cppcheck/passed-by-value", "low", "performance"],
		]);
		expect(findings[0]?.tags).toContain("cwe-788");
	});

	test("skips when no C/C++ files exist", async () => {
		const report = await runAuditor(cppcheck, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.dotnet-audit", () => {
	test("parses dotnet list package --vulnerable --format json", () => {
		const recorded = {
			version: 1,
			projects: [
				{
					path: "/repo/App/App.csproj",
					frameworks: [
						{
							framework: "net8.0",
							topLevelPackages: [
								{
									id: "Newtonsoft.Json",
									requestedVersion: "12.0.1",
									resolvedVersion: "12.0.1",
									vulnerabilities: [
										{
											severity: "High",
											advisoryurl:
												"https://github.com/advisories/GHSA-5crp-9r3c-p9vr",
										},
									],
								},
							],
							transitivePackages: [],
						},
					],
				},
			],
		};
		const findings = parseDotnetAuditReport(recorded, "/repo");
		expect(findings).toHaveLength(1);
		expect(findings[0]?.ruleId).toBe("code.dotnet-audit/vulnerable-dependency");
		expect(findings[0]?.severity).toBe("high");
		expect(findings[0]?.location?.file).toBe("App/App.csproj");
		expect(findings[0]?.tags).toContain("ghsa-5crp-9r3c-p9vr");
	});

	test("skips when no .csproj or .sln exists", async () => {
		const report = await runAuditor(dotnetAudit, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.sobelow", () => {
	test("parses mix sobelow --format json", () => {
		const recorded = {
			findings: {
				high_confidence: [
					{
						type: "SQL.Query: SQL injection",
						file: "lib/app_web/controllers/user_controller.ex",
						line: 15,
					},
				],
				medium_confidence: [
					{
						type: "Config.HTTPS: HTTPS not enabled",
						file: "config/prod.exs",
						line: 4,
					},
				],
				low_confidence: [],
			},
		};
		const findings = parseSobelowReport(recorded, "/repo");
		expect(findings.map((f) => [f.ruleId, f.severity, f.confidence])).toEqual([
			["code.sobelow/sql-query", "high", "high"],
			["code.sobelow/config-https", "medium", "medium"],
		]);
		expect(findings[0]?.tags).toEqual(
			expect.arrayContaining(["elixir", "cwe-89", "owasp-a03"]),
		);
	});

	test("skips when no mix.exs exists", async () => {
		const report = await runAuditor(sobelow, emptyDir());
		expect(report.results[0]?.status).toBe("skipped");
	});
});

describe("code.cargo-deny & code.cargo-geiger", () => {
	test("parses cargo deny check --format json NDJSON", () => {
		const ndjson = [
			JSON.stringify({
				type: "diagnostic",
				fields: {
					code: "A001",
					severity: "error",
					message: "Vulnerability in openssl",
					advisory: {
						id: "RUSTSEC-2023-0044",
						title: "OpenSSL advisory",
						url: "https://rustsec.org/advisories/RUSTSEC-2023-0044.html",
						aliases: ["CVE-2023-1234"],
						cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					},
				},
			}),
			JSON.stringify({
				type: "diagnostic",
				fields: {
					code: "L001",
					severity: "warning",
					message: "Unlicensed crate",
				},
			}),
		].join("\n");
		const findings = parseCargoDenyReport(ndjson, "Cargo.toml");
		expect(findings.map((f) => [f.ruleId, f.category])).toEqual([
			["code.cargo-deny/a001", "security"],
			["code.cargo-deny/l001", "compliance"],
		]);
		expect(findings[0]?.tags).toEqual(
			expect.arrayContaining(["rust", "owasp-a06", "cve-2023-1234"]),
		);
	});

	test("parses cargo geiger --output-format Json", () => {
		const recorded = {
			packages: [
				{
					package: { id: { name: "safe-crate", version: "1.0.0" } },
					unsafety: {
						used: {
							functions: { safe: 5, unsafe_: 0 },
							exprs: { safe: 10, unsafe_: 0 },
						},
					},
				},
				{
					package: { id: { name: "ffi-crate", version: "0.2.0" } },
					unsafety: {
						used: {
							functions: { safe: 2, unsafe_: 4 },
							exprs: { safe: 10, unsafe_: 8 },
							item_impls: { safe: 0, unsafe_: 0 },
							item_traits: { safe: 0, unsafe_: 0 },
							methods: { safe: 1, unsafe_: 0 },
						},
					},
				},
			],
		};
		const findings = parseCargoGeigerReport(recorded, "Cargo.toml");
		expect(findings).toHaveLength(1);
		expect(findings[0]?.ruleId).toBe("code.cargo-geiger/unsafe-usage");
		expect(findings[0]?.severity).toBe("medium");
		expect(findings[0]?.evidence).toBe("ffi-crate@0.2.0 (unsafe=12)");
	});

	test("skip when no Cargo.toml exists", async () => {
		const dir = emptyDir();
		expect((await runAuditor(cargoDeny, dir)).results[0]?.status).toBe(
			"skipped",
		);
		expect((await runAuditor(cargoGeiger, dir)).results[0]?.status).toBe(
			"skipped",
		);
	});
});
