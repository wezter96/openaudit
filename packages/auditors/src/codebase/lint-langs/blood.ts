import {
	type Category,
	defineAuditor,
	type FindingInput,
	type JsonObject,
	type JsonValue,
	requireTool,
	requireWorkspace,
	type Severity,
	skip,
} from "@openaudit/core";
import { Effect } from "effect";

import { arr, num, str } from "../../tool";
import { baseName, extOf, isRecord, kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, run, withTempDir } from "./shared";

const parseJsonObject = (stdout: string): JsonObject | undefined => {
	try {
		const value: JsonValue | undefined = JSON.parse(stdout);
		return isRecord(value) ? value : undefined;
	} catch {
		return undefined;
	}
};

/* -------------------------------------------------------------------------- */
/*                                  Bandage                                   */
/* -------------------------------------------------------------------------- */

const BANDAGE_ID = "code.bandage";
const BLOOD_SCANNER_ID = "code.blood-scanner";

const isBloodSource = (path: string): boolean => {
	const ext = extOf(path);
	return ext === "blood" || ext === "🩸";
};

const hasBloodManifest = (files: ReadonlyArray<string>): boolean =>
	files.some((f) => baseName(f) === "package.blood");

const BANDAGE_SEVERITY = new Map<string, Severity>([
	["error", "high"],
	["warn", "medium"],
	["warning", "medium"],
	["advice", "low"],
	["info", "info"],
]);

const BANDAGE_SECURITY_RULES = new Set([
	"ffi-null-check",
	"new-access",
	"ambient-libc",
	"cache-key-sort-in-hash",
	"cache-key-domain-literal",
	"cache-key-duplicate-domain",
	"cache-key-raw-blake3",
	"cache-key-push-str-in-hash",
	"cache-key-zero-hash-in-hash",
	"cache-key-truncated-digest",
	"cache-key-silent-some-pack",
]);

const BANDAGE_RELIABILITY_RULES = new Set([
	"utf8-slice",
	"parse-error",
	"silent-catch",
	"empty-catch-swallow",
	"silent-try-discard",
	"duplicate-match-arm",
	"bare-interp-access",
	"unsafe-text-push-byte",
	"blocking-sleep-in-task",
	"diverging-binary-operand",
	"irrefutable-let-assert",
	"unchecked-hash-mul",
]);

const BANDAGE_PERF_RULES = new Set([
	"clone-in-loop",
	"needless-clone",
	"redundant-self-copy",
	"clone-then-clear",
	"needless-get-cloned",
	"loop-transient-buffer",
	"discarded-allocating-call",
	"large-copy-struct",
	"remove-front-in-loop",
	"eager-front-compact",
	"reverse-pop-drain",
	"while-push-grow",
	"map-double-probe",
]);

const bandageCategory = (rule: string): Category => {
	if (BANDAGE_SECURITY_RULES.has(rule) || rule.startsWith("cache-key-")) {
		return "security";
	}
	if (BANDAGE_RELIABILITY_RULES.has(rule)) return "reliability";
	if (BANDAGE_PERF_RULES.has(rule)) return "performance";
	return "maintainability";
};

const positiveInt = (value: JsonValue | undefined): number | undefined => {
	const n = num(value);
	return n !== undefined && n > 0 ? Math.floor(n) : undefined;
};

/**
 * Parses `bandage check <dir> --format json --fail-on never` (`schema_version: 1`) output.
 * Pure static parser: never executes target code.
 */
export const parseBandageJson = (
	stdout: string,
	root: FilePath,
): FindingInput[] => {
	const doc = parseJsonObject(stdout);
	if (!doc) return [];
	const items = arr(doc.findings);
	const findings: FindingInput[] = [];
	for (const item of items) {
		if (!isRecord(item)) continue;
		const rule = str(item.rule)?.trim();
		const rawPath = str(item.path);
		if (!rule || !rawPath) continue;
		const file = inRoot(root, rawPath);
		if (!file) continue;
		const message = str(item.message)?.trim() || rule;
		const sevKey = (str(item.severity) ?? "warn").toLowerCase();
		const action = str(item.action)?.trim();
		const line = positiveInt(item.line);
		const endLine = positiveInt(item.end_line);
		findings.push({
			ruleId: `${BANDAGE_ID}/${kebab(rule)}`,
			title: truncate(message.replace(/\.$/, ""), 100),
			severity: BANDAGE_SEVERITY.get(sevKey) ?? "medium",
			category: bandageCategory(kebab(rule)),
			message: `${message} (bandage: ${rule})`,
			location: {
				file,
				line,
				...(endLine !== undefined && line !== undefined && endLine >= line
					? { endLine }
					: {}),
			},
			remediation:
				action ||
				"Address the finding reported by Bandage, or suppress it with a justified reason.",
			references: ["https://github.com/anveld-dev/bandage"],
			confidence: "high",
			tags: ["blood", "bandage"],
		});
	}
	return dedupe(findings);
};

export const bandage = defineAuditor({
	id: BANDAGE_ID,
	title: "Bandage Blood static analysis",
	description:
		"Runs `bandage check --format json` over Blood source files (`.blood`, `.🩸`) for dead code, lint rules, cognitive complexity, duplication, import cycles, and safety bugs. Pure static analysis: never compiles or executes target code.",
	categories: ["security", "reliability", "performance", "maintainability"],
	targets: ["codebase"],
	engine: "external",
	tool: "bandage",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some(isBloodSource)) {
				return yield* skip("No Blood files in the workspace");
			}
			const bin = yield* requireTool(
				ctx,
				"bandage",
				"Install: https://github.com/anveld-dev/bandage/releases",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const res = yield* run(
						ctx,
						[
							bin,
							"check",
							ws.absolute("."),
							"--format",
							"json",
							"--fail-on",
							"never",
						],
						{ cwd: tmp, okCodes: [0, 1] },
					);
					return parseBandageJson(res.stdout, ws.root);
				}),
			);
		}),
});

/* -------------------------------------------------------------------------- */
/*                               Blood Scanner                                */
/* -------------------------------------------------------------------------- */

const SCANNER_SEVERITY = new Map<string, Severity>([
	["critical", "critical"],
	["high", "high"],
	["medium", "medium"],
	["low", "low"],
	["info", "info"],
]);

/**
 * Parses `blood-scanner scan <dir> --format json` (`blood-scan-result.v2`) output.
 * Accepted/suppressed findings (`suppression != null`) are omitted.
 */
export const parseBloodScannerJson = (
	stdout: string,
	root: FilePath,
): FindingInput[] => {
	const doc = parseJsonObject(stdout);
	if (!doc) return [];
	const evidence = arr(doc.evidence);
	const findings: FindingInput[] = [];
	for (const item of evidence) {
		if (!isRecord(item)) continue;
		if (item.suppression !== null && item.suppression !== undefined) continue;
		const ruleId = str(item.ruleId)?.trim();
		const rawFile = str(item.file);
		if (!ruleId || !rawFile) continue;
		const file = inRoot(root, rawFile);
		if (!file) continue;
		const message = str(item.message)?.trim() || ruleId;
		const sevKey = (str(item.severity) ?? "medium").toLowerCase();
		const remediation = str(item.remediation)?.trim();
		findings.push({
			ruleId: `${BLOOD_SCANNER_ID}/${kebab(ruleId)}`,
			title: truncate(message.replace(/\.$/, ""), 100),
			severity: SCANNER_SEVERITY.get(sevKey) ?? "medium",
			category:
				sevKey === "critical" || sevKey === "high"
					? "security"
					: "supply-chain",
			message: `${message} (blood-scanner: ${ruleId})`,
			location: {
				file,
				line: positiveInt(item.line),
			},
			remediation:
				remediation ||
				"Address the supply-chain or security finding reported by HOL Blood Scanner.",
			references: ["https://github.com/hashgraph-online/blood-scanner"],
			confidence: "high",
			tags: ["blood", "blood-scanner", "supply-chain"],
		});
	}
	return dedupe(findings);
};

export const bloodScanner = defineAuditor({
	id: BLOOD_SCANNER_ID,
	title: "HOL Blood Scanner",
	description:
		"Runs `blood-scanner scan --format json` over Blood projects (`.blood`, `.🩸`, `package.blood`) for secrets, unpinned dependencies, native FFI code, risky workflows, and supply-chain checks. Pure read-only static analysis without trusting project config.",
	categories: ["security", "supply-chain"],
	targets: ["codebase"],
	engine: "external",
	tool: "blood-scanner",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some(isBloodSource) && !hasBloodManifest(files)) {
				return yield* skip("No Blood project files in the workspace");
			}
			const bin = yield* requireTool(
				ctx,
				"blood-scanner",
				"Install: https://github.com/hashgraph-online/blood-scanner/releases",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const res = yield* run(
						ctx,
						[bin, "scan", ws.absolute("."), "--format", "json"],
						{ cwd: tmp, okCodes: [0, 1] },
					);
					return parseBloodScannerJson(res.stdout, ws.root);
				}),
			);
		}),
});
