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

const CPPCHECK_SEVERITY: Record<string, Severity> = {
	error: "high",
	warning: "medium",
	performance: "low",
	portability: "low",
	style: "info",
	information: "info",
};

const cppcheckCategory = (
	severity: string,
	cwe: number | undefined,
): Category => {
	if (cwe !== undefined && SECURITY_CWES.has(cwe)) return "security";
	if (severity === "performance") return "performance";
	if (
		severity === "error" ||
		severity === "warning" ||
		severity === "portability"
	)
		return "reliability";
	return "maintainability";
};

const FIELD_SEP = "\u001f";
export const CPPCHECK_TEMPLATE = `{file}${FIELD_SEP}{line}${FIELD_SEP}{column}${FIELD_SEP}{severity}${FIELD_SEP}{id}${FIELD_SEP}{cwe}${FIELD_SEP}{message}`;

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
		const line = raw.trim();
		if (!line.includes(FIELD_SEP)) continue;
		const parts = line.split(FIELD_SEP);
		if (parts.length < 7) continue;
		const [
			filePath = "",
			lineStr = "",
			colStr = "",
			sevRaw = "",
			id = "",
			cweStr = "",
			...msgParts
		] = parts;
		if (!id || id === "missingInclude" || id === "missingIncludeSystem")
			continue;
		const file = inRoot(root, filePath);
		if (!file) continue;
		const sevKey = sevRaw.toLowerCase();
		const severity = CPPCHECK_SEVERITY[sevKey] ?? "low";
		const cweNum = Number.parseInt(cweStr, 10);
		const cwe = Number.isFinite(cweNum) && cweNum > 0 ? cweNum : undefined;
		const message = msgParts.join(FIELD_SEP).trim() || id;
		const lineNo = Number.parseInt(lineStr, 10);
		const colNo = Number.parseInt(colStr, 10);
		findings.push({
			ruleId: `${ID}/${kebab(id)}`,
			title: truncate(message.replace(/\.$/, ""), 100),
			severity,
			category: cppcheckCategory(sevKey, cwe),
			message: `${message} (cppcheck: ${id})`,
			location: {
				file,
				line: Number.isFinite(lineNo) && lineNo > 0 ? lineNo : undefined,
				column: Number.isFinite(colNo) && colNo > 0 ? colNo : undefined,
			},
			remediation:
				"Fix the static analysis issue reported by cppcheck, or add a justified inline suppression comment.",
			references: cwe ? [cweUrl(cwe)] : [],
			confidence: "high",
			tags: ["c-cpp", ...(cwe ? [`cwe-${cwe}`] : [])],
		});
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
