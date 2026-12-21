import { describe, expect, test } from "bun:test";

import { parseFlawfinderSarif } from "../src/codebase/flawfinder";
import { parsePyrightReport } from "../src/codebase/lint-langs/pyright";
import { parseRubocopReport } from "../src/codebase/lint-langs/ruby";
import {
	parseSqlfluffReport,
	sqlfluffCommand,
} from "../src/codebase/lint-langs/sql";
import { parseComposerAuditReport } from "../src/codebase/supply-chain/php";
import { parseBundlerAuditReport } from "../src/codebase/supply-chain/ruby";
import { parseNucleiOutput } from "../src/web/nuclei";

describe("parsePyrightReport", () => {
	test("maps diagnostics to 1-based locations and severities", () => {
		const findings = parsePyrightReport(
			{
				generalDiagnostics: [
					{
						file: "/repo/src/app.py",
						severity: "error",
						message:
							'Argument of type "str" cannot be assigned to parameter "n" of type "int"',
						rule: "reportArgumentType",
						range: {
							start: { line: 11, character: 4 },
							end: { line: 11, character: 10 },
						},
					},
					{
						file: "/repo/src/app.py",
						severity: "warning",
						message: '"unused" is not accessed',
						rule: "reportUnusedVariable",
						range: { start: { line: 2, character: 0 } },
					},
					{
						file: "/outside/other.py",
						severity: "error",
						message: "ignored outside root",
					},
				],
			},
			"/repo",
		);
		expect(findings).toHaveLength(2);
		expect(findings[0]).toMatchObject({
			ruleId: "code.pyright/report-argument-type",
			severity: "medium",
			category: "reliability",
			location: { file: "src/app.py", line: 12, column: 5 },
		});
		expect(findings[1]).toMatchObject({
			ruleId: "code.pyright/report-unused-variable",
			severity: "low",
			category: "maintainability",
			location: { file: "src/app.py", line: 3, column: 1 },
		});
	});
});

describe("parseRubocopReport", () => {
	test("maps Security, Lint, and Style cops", () => {
		const findings = parseRubocopReport(
			{
				files: [
					{
						path: "/repo/app/controllers/users.rb",
						offenses: [
							{
								severity: "warning",
								message: "The use of `eval` is a serious security risk.",
								cop_name: "Security/Eval",
								location: { start_line: 14, start_column: 5 },
							},
							{
								severity: "convention",
								message: "Line is too long.",
								cop_name: "Layout/LineLength",
								location: { start_line: 20, start_column: 121 },
							},
						],
					},
				],
			},
			"/repo",
		);
		expect(findings).toHaveLength(2);
		expect(findings[0]).toMatchObject({
			ruleId: "code.rubocop/security-eval",
			severity: "medium",
			category: "security",
			location: { file: "app/controllers/users.rb", line: 14, column: 5 },
		});
		expect(findings[1]).toMatchObject({
			ruleId: "code.rubocop/layout-line-length",
			severity: "info",
			category: "maintainability",
		});
	});
});

describe("parseSqlfluffReport", () => {
	test("maps SQL lint and parse violations", () => {
		const findings = parseSqlfluffReport(
			[
				{
					filepath: "/repo/db/query.sql",
					violations: [
						{
							start_line_no: 4,
							start_line_pos: 1,
							code: "LT01",
							description:
								"Expected single whitespace between SELECT and column.",
						},
						{
							start_line_no: 9,
							start_line_pos: 12,
							code: "PRS",
							description: "Line 9, Position 12: Found unparsable section.",
						},
					],
				},
			],
			"/repo",
		);
		expect(findings).toHaveLength(2);
		expect(findings[0]).toMatchObject({
			ruleId: "code.sqlfluff/lt01",
			severity: "low",
			category: "maintainability",
			location: { file: "db/query.sql", line: 4, column: 1 },
		});
		expect(findings[1]).toMatchObject({
			ruleId: "code.sqlfluff/prs",
			severity: "medium",
			category: "reliability",
		});
	});
});

describe("sqlfluffCommand", () => {
	test("ignores the target's config and forces the raw templater", () => {
		const cmd = sqlfluffCommand("sqlfluff", "/tmp/x/sqlfluff.cfg", "/repo");
		expect(cmd).toContain("--ignore-local-config");
		expect(
			cmd.slice(cmd.indexOf("--config"), cmd.indexOf("--config") + 2),
		).toEqual(["--config", "/tmp/x/sqlfluff.cfg"]);
		expect(
			cmd.slice(cmd.indexOf("--templater"), cmd.indexOf("--templater") + 2),
		).toEqual(["--templater", "raw"]);
		expect(cmd.slice(-2)).toEqual(["--", "/repo"]);
	});
});

describe("parseFlawfinderSarif", () => {
	test("maps SARIF findings and extracts CWE tags", () => {
		const findings = parseFlawfinderSarif(
			{
				runs: [
					{
						results: [
							{
								ruleId: "FF1004",
								level: "error",
								message: {
									text: "buffer/strcpy: Does not check for buffer overflows when copying to destination (CWE-120).",
								},
								locations: [
									{
										physicalLocation: {
											artifactLocation: { uri: "src/net.c" },
											region: { startLine: 42, startColumn: 3 },
										},
									},
								],
							},
						],
					},
				],
			},
			"/repo",
		);
		expect(findings).toHaveLength(1);
		expect(findings[0]).toMatchObject({
			ruleId: "code.flawfinder/ff1004",
			severity: "high",
			category: "security",
			location: { file: "src/net.c", line: 42, column: 3 },
		});
		expect(findings[0]?.tags).toContain("cwe-120");
	});
});

describe("parseBundlerAuditReport", () => {
	test("maps unpatched_gem advisories", () => {
		const findings = parseBundlerAuditReport(
			{
				results: [
					{
						type: "unpatched_gem",
						gem: { name: "rack", version: "2.2.3" },
						advisory: {
							id: "CVE-2022-30122",
							cve: "2022-30122",
							ghsa: "GHSA-hxqx-xwvh-44m2",
							title: "Denial of Service Vulnerability in Rack",
							criticality: "high",
							url: "https://github.com/advisories/GHSA-hxqx-xwvh-44m2",
							patched_versions: [">= 2.2.3.1"],
						},
					},
				],
			},
			"Gemfile.lock",
		);
		expect(findings).toHaveLength(1);
		expect(findings[0]).toMatchObject({
			severity: "high",
			location: { file: "Gemfile.lock" },
		});
		expect(findings[0]?.tags).toContain("cve-2022-30122");
	});
});

describe("parseComposerAuditReport", () => {
	test("maps Packagist advisories", () => {
		const findings = parseComposerAuditReport(
			{
				advisories: {
					"symfony/http-kernel": [
						{
							advisoryId: "PKSA-1234-5678",
							packageName: "symfony/http-kernel",
							affectedVersions: ">=6.0,<6.4.5",
							title: "Cache poisoning via X-Forwarded-Host",
							cve: "CVE-2024-12345",
							link: "https://symfony.com/cve-2024-12345",
							severity: "high",
						},
					],
				},
			},
			"composer.lock",
		);
		expect(findings).toHaveLength(1);
		expect(findings[0]).toMatchObject({
			severity: "high",
			location: { file: "composer.lock" },
		});
		expect(findings[0]?.tags).toContain("cve-2024-12345");
	});
});

describe("parseNucleiOutput", () => {
	test("maps Nuclei JSONL matches with CVE and CWE tags", () => {
		const line = JSON.stringify({
			"template-id": "CVE-2024-3094",
			"matcher-name": "version",
			"matched-at": "https://example.com/admin",
			info: {
				name: "Exposed Admin Console",
				severity: "high",
				description: "An unauthenticated admin console is reachable.",
				tags: ["cve", "exposure"],
				reference: ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"],
				classification: {
					"cve-id": ["CVE-2024-3094"],
					"cwe-id": ["CWE-284"],
				},
			},
		});
		const findings = parseNucleiOutput(`${line}\n`, "https://example.com");
		expect(findings).toHaveLength(1);
		expect(findings[0]).toMatchObject({
			ruleId: "web.nuclei/cve-2024-3094",
			severity: "high",
			category: "security",
			location: { url: "https://example.com/admin" },
		});
		expect(findings[0]?.tags).toEqual(
			expect.arrayContaining(["nuclei", "cve-2024-3094", "cwe-284"]),
		);
	});
});
