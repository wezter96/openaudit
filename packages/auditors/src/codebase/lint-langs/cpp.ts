import {
	type Category,
	defineAuditor,
	type FindingInput,
	requireTool,
	requireWorkspace,
	type Severity,
	skip,
} from "@openaudit/core";
import { Effect } from "effect";

import { cweUrl, extOf, kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, run, withTempDir } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                  Cppcheck                                  */
/* -------------------------------------------------------------------------- */

const ID = "code.cppcheck";

const C_EXTS = new Set(["c", "cpp", "cc", "cxx", "h", "hpp", "hh", "hxx"]);

const SECURITY_CWES = new Set([
	119, 120, 121, 122, 125, 134, 190, 191, 401, 415, 416, 476, 676, 787, 788,
	823, 824,
]);

const CPPCHECK_SEVERITY = new Map<string, Severity>([
	["error", "high"],
	["warning", "medium"],
	["performance", "low"],
	["portability", "low"],
	["style", "info"],
	["information", "info"],
]);

const RELIABILITY_SEVERITIES = new Set(["error", "warning", "portability"]);
const IGNORED_IDS = new Set(["missingInclude", "missingIncludeSystem"]);

const cppcheckCategory = (
	severity: string,
	cwe: number | undefined,
): Category => {
	if (cwe !== undefined && SECURITY_CWES.has(cwe)) return "security";
	if (severity === "performance") return "performance";
	if (RELIABILITY_SEVERITIES.has(severity)) return "reliability";
	return "maintainability";
};

const positiveInt = (raw: string): number | undefined => {
	const n = Number.parseInt(raw, 10);
	return Number.isFinite(n) && n > 0 ? n : undefined;
};

const FIELD_SEP = "\u001f";
export const CPPCHECK_TEMPLATE = `{file}${FIELD_SEP}{line}${FIELD_SEP}{column}${FIELD_SEP}{severity}${FIELD_SEP}{id}${FIELD_SEP}{cwe}${FIELD_SEP}{message}`;

interface CppcheckRow {
	readonly file: FilePath;
	readonly lineStr: string;
	readonly colStr: string;
	readonly sevKey: string;
	readonly id: string;
	readonly cwe: number | undefined;
	readonly message: string;
}

const buildCppcheckFinding = (row: CppcheckRow): FindingInput => ({
	ruleId: `${ID}/${kebab(row.id)}`,
	title: truncate(row.message.replace(/\.$/, ""), 100),
	severity: CPPCHECK_SEVERITY.get(row.sevKey) ?? "low",
	category: cppcheckCategory(row.sevKey, row.cwe),
	message: `${row.message} (cppcheck: ${row.id})`,
	location: {
		file: row.file,
		line: positiveInt(row.lineStr),
		column: positiveInt(row.colStr),
	},
	remediation:
		"Fix the static analysis issue reported by cppcheck, or add a justified inline suppression comment.",
	references: row.cwe ? [cweUrl(row.cwe)] : [],
	confidence: "high",
	tags: ["c-cpp", ...(row.cwe ? [`cwe-${row.cwe}`] : [])],
});

const parseCppcheckLine = (
	raw: string,
	root: FilePath,
): FindingInput | undefined => {
	const line = raw.trim();
	const parts = line.split(FIELD_SEP);
	if (parts.length < 7) return undefined;
	const [
		filePath = "",
		lineStr = "",
		colStr = "",
		sevRaw = "",
		id = "",
		cweStr = "",
		...msgParts
	] = parts;
	if (!id || IGNORED_IDS.has(id)) return undefined;
	const file = inRoot(root, filePath);
	if (!file) return undefined;
	return buildCppcheckFinding({
		file,
		lineStr,
		colStr,
		sevKey: sevRaw.toLowerCase(),
		id,
		cwe: positiveInt(cweStr),
		message: msgParts.join(FIELD_SEP).trim() || id,
	});
};

/**
 * Parses `cppcheck --template=...` stderr lines:
 * `file\x1fline\x1fcolumn\x1fseverity\x1fid\x1fcwe\x1fmessage`
 */
export const parseCppcheckOutput = (
	stderr: string,
	root: FilePath,
): FindingInput[] => {
	const findings: FindingInput[] = [];
	for (const raw of stderr.split("\n")) {
		const finding = parseCppcheckLine(raw, root);
		if (finding) findings.push(finding);
	}
	return dedupe(findings);
};

export const cppcheck = defineAuditor({
	id: ID,
	title: "Cppcheck C/C++ analysis",
	description:
		"Runs `cppcheck` over C and C++ source/header files (`.c`, `.cpp`, `.h`, `.hpp`). Pure static analysis: never compiles or executes target code.",
	categories: ["security", "reliability", "performance", "maintainability"],
	targets: ["codebase"],
	engine: "external",
	tool: "cppcheck",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => C_EXTS.has(extOf(f))))
				return yield* skip("No C/C++ files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"cppcheck",
				"Install: brew install cppcheck (or apt install cppcheck).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const res = yield* run(
						ctx,
						[
							bin,
							"--enable=warning,style,performance,portability",
							`--template=${CPPCHECK_TEMPLATE}`,
							"--quiet",
							"--error-exitcode=0",
							ws.absolute("."),
						],
						{ cwd: tmp, okCodes: [0] },
					);
					return parseCppcheckOutput(res.stderr || res.stdout, ws.root);
				}),
			);
		}),
});
