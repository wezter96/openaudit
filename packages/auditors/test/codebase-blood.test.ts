import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { hygiene } from "../src/codebase/hygiene";
import {
	parseBandageJson,
	parseBloodScannerJson,
} from "../src/codebase/lint-langs/blood";
import {
	bloodLockfileFindings,
	bloodManifestFindings,
	hasCoveringBloodLock,
	parseBloodLock,
	parseBloodManifest,
} from "../src/codebase/lockfiles/blood";
import { scanSecurity } from "../src/codebase/security";
import { isLockfile, isTestPath, languageOf } from "../src/codebase/util";
import { ruleIds, runAuditor } from "./helpers";

describe("Blood & C++ language helpers", () => {
	test("recognizes .blood, .🩸, and missing C++ extensions", () => {
		expect(languageOf("src/main.blood")).toBe("blood");
		expect(languageOf("src/main.🩸")).toBe("blood");
		expect(languageOf("src/util.cxx")).toBe("c");
		expect(languageOf("include/util.hh")).toBe("c");
		expect(languageOf("include/util.hxx")).toBe("c");
	});

	test("recognizes package.lock and Blood test files", () => {
		expect(isLockfile("package.lock")).toBe(true);
		expect(isLockfile("sub/package.lock")).toBe(true);
		expect(
			hasCoveringBloodLock(
				"examples/charts/core/package.blood",
				new Set(["package.lock"]),
			),
		).toBe(true);
		expect(
			hasCoveringBloodLock(
				"examples/charts/core/package.blood",
				new Set(["other/package.lock"]),
			),
		).toBe(false);
		expect(isTestPath("src/parser_tests.blood")).toBe(true);
		expect(isTestPath("src/parser_test.blood")).toBe(true);
		expect(isTestPath("src/parser.blood")).toBe(false);
	});
});

describe("Blood manifest & lockfile auditing", () => {
	const bloodhookManifest = `
/// A Git hook runner with the features of lefthook 2.3.3.
Package {
    name: "bloodhook"
    version: "0.0.3"
    src: "."
    entry: "bloodhook.main"
    ffi: Ffi { symbols: ["signal"] }
    deps: [
        Dep { name: "yaml", source: .Blood }
        Dep { name: "toml", source: .Blood }
        Dep { name: "pty", source: .Blood, allow_ffi: true }
    ]
}
`;

	const bloodhookLock = `
Lock {
  deps: [
    LockedDep {
      name: "pty"
      url: "https://github.com/anomalyco/blood.git"
      version: "0.1.0"
      ref: "refs/tags/v0.0.19"
      commit: "2d107f137191b2c89b36998034017627a48fbf34"
      hash: "blake3:bd285ac199a953fe4733a748978423634666b2e01800c60b148c0acb51723b7a"
      path: "pkg/pty"
      allow_ffi: true
    }
    LockedDep {
      name: "toml"
      url: "https://github.com/anomalyco/blood.git"
      version: "0.1.0"
      ref: "refs/tags/v0.0.19"
      commit: "2d107f137191b2c89b36998034017627a48fbf34"
      hash: "blake3:f0aad1925d648c788bafea66f2ae4b56634b457c288f2f325191b99ee2632921"
      path: "pkg/toml"
    }
  ]
}
`;

	test("parses bloodhook package.blood and package.lock", () => {
		const manifest = parseBloodManifest(bloodhookManifest);
		expect(manifest.deps.length).toBe(3);
		expect(manifest.deps.find((d) => d.name === "pty")?.allowFfi).toBe(true);

		const locked = parseBloodLock(bloodhookLock);
		expect(locked.length).toBe(2);
		expect(locked[0]?.hash?.startsWith("blake3:")).toBe(true);

		const mFindings = bloodManifestFindings(
			{ path: "package.blood", text: bloodhookManifest },
			true,
		);
		expect(mFindings.map((f) => f.ruleId)).toEqual([
			"code.lockfiles/blood-dep-allow-ffi",
		]);

		const lFindings = bloodLockfileFindings({
			path: "package.lock",
			text: bloodhookLock,
		});
		expect(lFindings.map((f) => f.ruleId)).toEqual([
			"code.lockfiles/blood-dep-allow-ffi",
		]);
	});

	test("flags missing lockfile, unpinned git dep, HTTP URL, and missing integrity", () => {
		const badManifest = `
Package {
    name: "demo"
    version: "0.1.0"
    deps: [
        Dep { name: "evil", source: .Git { url: "http://example.com/evil.git" } }
    ]
}
`;
		const mFindings = bloodManifestFindings(
			{ path: "package.blood", text: badManifest },
			false,
		);
		expect(mFindings.map((f) => f.ruleId).sort()).toEqual([
			"code.lockfiles/blood-insecure-url",
			"code.lockfiles/blood-missing-lockfile",
			"code.lockfiles/blood-unpinned-dep",
		]);

		const badLock = `
Lock {
  deps: [
    LockedDep {
      name: "evil"
      url: "http://example.com/evil.git"
    }
  ]
}
`;
		const lFindings = bloodLockfileFindings({
			path: "package.lock",
			text: badLock,
		});
		expect(lFindings.map((f) => f.ruleId).sort()).toEqual([
			"code.lockfiles/blood-insecure-url",
			"code.lockfiles/blood-missing-integrity",
			"code.lockfiles/blood-unpinned-dep",
		]);
	});
});

describe("Blood built-in security rules", () => {
	test("flags interpolated shell commands, HTTP API endpoints, and undocumented FFI", () => {
		const src = `
namespace demo
pub fn run(user: str) {
    std.process.Command("sh -c \${user}")
    let _url = "http://api.service.example/v1/users"
}
@c_fn
extern fn dangerous(ptr: *u8) -> i32

/// Safe wrapper checked for non-null input by caller.
@c_fn
extern fn documented(ptr: *u8) -> i32
`;
		const findings = scanSecurity({ path: "src/main.blood", text: src });
		const rules = findings.map((f) => f.ruleId);
		expect(rules).toContain("code.security/command-injection");
		expect(rules).toContain("code.security/blood-native-boundary");
		// The documented @c_fn should not be flagged.
		expect(
			findings.filter((f) => f.ruleId === "code.security/blood-native-boundary")
				.length,
		).toBe(1);
	});
});

describe("parseBandageJson", () => {
	test("maps Bandage schema_version 1 findings accurately", () => {
		const recorded = JSON.stringify({
			tool: "bandage",
			schema_version: 1,
			command: "check",
			root: ".",
			summary: {
				files: 12,
				lines: 1840,
				errors: 2,
				warnings: 1,
				advice: 1,
				suppressed: 0,
				known: 0,
				gone: 0,
				complex_functions: 1,
			},
			duplication: {
				percent: 3.4,
				lines: 1840,
				duplicated_lines: 62,
				over_limit: false,
			},
			findings: [
				{
					id: "ffi-null-check:src/ffi.blood:open",
					rule: "ffi-null-check",
					severity: "error",
					path: "/repo/src/ffi.blood",
					line: 14,
					end_line: 16,
					name: "open",
					message: "Pointer from C call is dereferenced without a null check.",
					action: "Check for null before reading from the pointer.",
					weight: 1,
				},
				{
					id: "clone-in-loop:src/hot.blood:collect",
					rule: "clone-in-loop",
					severity: "warn",
					path: "src/hot.blood",
					line: 42,
					end_line: 44,
					name: "collect",
					message: "Value cloned inside loop.",
					action: "Borrow or move the value out of the loop.",
					weight: 1,
				},
				{
					id: "unused-function:src/old.blood:helper",
					rule: "unused-function",
					severity: "advice",
					path: "src/old.blood",
					line: 5,
					end_line: 9,
					name: "helper",
					message: "Nothing calls helper.",
					action: "Delete the function or mark it as an entry point.",
					fixable: false,
					weight: 1,
				},
				{
					id: "outside:../other.blood:x",
					rule: "unused-function",
					severity: "error",
					path: "/outside/other.blood",
					line: 1,
					end_line: 1,
					name: "x",
					message: "Outside workspace.",
					action: "Ignore.",
					weight: 1,
				},
			],
		});
		const findings = parseBandageJson(recorded, "/repo");
		expect(findings.length).toBe(3);
		expect(findings[0]?.ruleId).toBe("code.bandage/ffi-null-check");
		expect(findings[0]?.severity).toBe("high");
		expect(findings[0]?.category).toBe("security");
		expect(findings[0]?.location?.file).toBe("src/ffi.blood");
		expect(findings[1]?.category).toBe("performance");
		expect(findings[1]?.severity).toBe("medium");
		expect(findings[2]?.category).toBe("maintainability");
		expect(findings[2]?.severity).toBe("low");
	});
});

describe("parseBloodScannerJson", () => {
	test("maps blood-scan-result.v2 evidence and skips suppressed entries", () => {
		const recorded = JSON.stringify({
			schemaVersion: "blood-scan-result.v2",
			evidence: [
				{
					id: "fp-1",
					ruleId: "unpinned_git_dep",
					severity: "high",
					file: "/repo/package.blood",
					line: 7,
					message: "Git dependency is not pinned to a commit SHA.",
					remediation: "Pin the dep in package.lock.",
					testCode: null,
					suppression: null,
				},
				{
					id: "fp-2",
					ruleId: "native_ffi",
					severity: "medium",
					file: "src/ffi.blood",
					line: 10,
					message: "Uses native FFI.",
					remediation: "Document why FFI is required.",
					testCode: null,
					suppression: {
						reason: "Reviewed",
						owner: "anton",
						expires: "2027-01-01",
					},
				},
			],
		});
		const findings = parseBloodScannerJson(recorded, "/repo");
		expect(findings.length).toBe(1);
		expect(findings[0]?.ruleId).toBe("code.blood-scanner/unpinned-git-dep");
		expect(findings[0]?.severity).toBe("high");
		expect(findings[0]?.category).toBe("security");
		expect(findings[0]?.location).toEqual({
			file: "package.blood",
			line: 7,
		});
	});
});

describe("Blood hygiene lockfile check", () => {
	test("accepts package.lock when package.blood accompanies package.json", async () => {
		const dir = mkdtempSync(join(tmpdir(), "openaudit-blood-hygiene-"));
		try {
			writeFileSync(join(dir, "package.json"), '{"name":"demo","bin":{}}');
			writeFileSync(join(dir, "package.blood"), 'package { name: "demo" }');
			writeFileSync(join(dir, "package.lock"), "deps = []\n");
			const report = await runAuditor(hygiene, dir);
			expect(ruleIds(report)).not.toContain("code.hygiene/lockfile-missing");
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
