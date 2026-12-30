import {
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

import { arr, num, parseJson, str } from "../../tool";
import { extOf, isRecord, kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, run, withTempDir } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                  pyright                                   */
/* -------------------------------------------------------------------------- */

const ID = "code.pyright";

const PYRIGHT_SEVERITY = new Map<string, Severity>([
	["error", "medium"],
	["warning", "low"],
	["information", "info"],
]);

const startPos = (
	diag: JsonObject,
): {
	readonly line?: number | undefined;
	readonly column?: number | undefined;
} => {
	const range = isRecord(diag.range) ? diag.range : undefined;
	const start = range && isRecord(range.start) ? range.start : undefined;
	const line = num(start?.line);
	const col = num(start?.character);
	return {
		line: line !== undefined ? line + 1 : undefined,
		column: col !== undefined ? col + 1 : undefined,
	};
};

const toPyrightFinding = (
	diag: JsonObject,
	root: FilePath,
): FindingInput | undefined => {
	const file = inRoot(root, str(diag.file));
	if (!file) return undefined;
	const rule = str(diag.rule) ?? "type-error";
	const message = (str(diag.message) ?? rule).replace(/\s+/g, " ").trim();
	const sevKey = (str(diag.severity) ?? "error").toLowerCase();
	const severity = PYRIGHT_SEVERITY.get(sevKey) ?? "low";
	const pos = startPos(diag);
	return {
		ruleId: `${ID}/${kebab(rule)}`,
		title: truncate(message.replace(/\.$/, ""), 100),
		severity,
		category: severity === "medium" ? "reliability" : "maintainability",
		message: `${message} (pyright: ${rule})`,
		location: { file, line: pos.line, column: pos.column },
		remediation:
			"Fix the Python type mismatch or narrow the type with an explicit check or annotation.",
		references: ["https://microsoft.github.io/pyright/#/configuration"],
		confidence: "high",
		tags: ["python", "types"],
	};
};

/** Parses `pyright --outputjson` output. */
export const parsePyrightReport = (
	json: JsonValue | undefined,
	root: FilePath,
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const diag of arr(json.generalDiagnostics)) {
		if (!isRecord(diag)) continue;
		const finding = toPyrightFinding(diag, root);
		if (finding) findings.push(finding);
	}
	return dedupe(findings);
};

export const pyright = defineAuditor({
	id: ID,
	title: "Pyright Python type check",
	description:
		"Runs `pyright --outputjson` over Python files (`.py`). Pure static type analysis in Node/TypeScript: never executes target Python code or plugins.",
	categories: ["reliability", "maintainability"],
	targets: ["codebase"],
	engine: "external",
	tool: "pyright",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => extOf(f) === "py"))
				return yield* skip("No Python (.py) files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"pyright",
				"Install: npm i -g pyright (or pipx install pyright).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const res = yield* run(
						ctx,
						[bin, "--outputjson", ws.absolute(".")],
						// 0 = clean, 1 = type errors found.
						{ cwd: tmp, okCodes: [0, 1] },
					);
					if (!res.stdout.trim()) return [];
					return parsePyrightReport(
						yield* parseJson(res.stdout, "pyright"),
						ws.root,
					);
				}),
			);
		}),
});
