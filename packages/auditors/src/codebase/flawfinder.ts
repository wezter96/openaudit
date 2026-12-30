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

import { arr, num, parseJson, relPath, runCommand, str } from "../tool";
import { cweUrl, extOf, isRecord, kebab, truncate } from "./util";

/* -------------------------------------------------------------------------- */
/*                                 Flawfinder                                 */
/* -------------------------------------------------------------------------- */

const ID = "code.flawfinder";

const C_EXTS = new Set(["c", "cpp", "cc", "cxx", "h", "hpp", "hh", "hxx"]);
const CWE_RE = /CWE-(\d+)/i;

const FLAWFINDER_SEVERITY = new Map<string, Severity>([
	["error", "high"],
	["warning", "medium"],
	["note", "low"],
]);

const propObj = (
	obj: JsonObject | undefined,
	key: string,
): JsonObject | undefined => {
	const val = obj?.[key];
	return isRecord(val) ? val : undefined;
};

const sarifLocation = (
	item: JsonObject,
	root: string,
):
	| { file: string; line?: number | undefined; column?: number | undefined }
	| undefined => {
	const first = arr(item.locations).find(isRecord);
	const phys = propObj(first, "physicalLocation");
	const uri = str(propObj(phys, "artifactLocation")?.uri)?.replace(
		/^file:\/\//,
		"",
	);
	const file = relPath(root, uri);
	if (!file) return undefined;
	const region = propObj(phys, "region");
	return {
		file,
		line: num(region?.startLine),
		column: num(region?.startColumn),
	};
};

const toFlawfinderFinding = (
	item: JsonObject,
	root: string,
): FindingInput | undefined => {
	const loc = sarifLocation(item, root);
	if (!loc) return undefined;
	const rule = str(item.ruleId) ?? "finding";
	const message = (str(propObj(item, "message")?.text) ?? rule)
		.replace(/\s+/g, " ")
		.trim();
	const level = (str(item.level) ?? "warning").toLowerCase();
	const cweMatch = CWE_RE.exec(message);
	const cwe = cweMatch?.[1] ? Number.parseInt(cweMatch[1], 10) : undefined;
	return {
		ruleId: `${ID}/${kebab(rule)}`,
		title: truncate(message.replace(/\.$/, ""), 100),
		severity: FLAWFINDER_SEVERITY.get(level) ?? "medium",
		category: "security",
		message: `${message} (flawfinder: ${rule})`,
		location: loc,
		remediation:
			"Replace unsafe C/C++ library calls with bounds-checked alternatives and validate buffer lengths.",
		references: [
			"https://dwheeler.com/flawfinder/",
			...(cwe ? [cweUrl(cwe)] : []),
		],
		confidence: "medium",
		tags: ["c-cpp", ...(cwe ? [`cwe-${cwe}`] : [])],
	};
};

/** Parses SARIF 2.1.0 output from `flawfinder --sarif`. */
export const parseFlawfinderSarif = (
	json: JsonValue | undefined,
	root: string,
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const runObj of arr(json.runs)) {
		if (!isRecord(runObj)) continue;
		for (const item of arr(runObj.results)) {
			if (!isRecord(item)) continue;
			const finding = toFlawfinderFinding(item, root);
			if (finding) findings.push(finding);
		}
	}
	return findings;
};

export const flawfinder = defineAuditor({
	id: ID,
	title: "Flawfinder C/C++ SAST",
	description:
		"Runs `flawfinder --sarif` over C and C++ source/header files (`.c`, `.cpp`, `.h`, `.hpp`) to detect buffer overflows, format-string bugs, and unsafe calls without compiling target code.",
	categories: ["security"],
	targets: ["codebase"],
	engine: "external",
	tool: "flawfinder",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => C_EXTS.has(extOf(f))))
				return yield* skip("No C/C++ files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"flawfinder",
				"Install: pipx install flawfinder (or brew install flawfinder).",
			);
			const res = yield* runCommand(
				ctx,
				[bin, "--sarif", "--minlevel=2", ws.absolute(".")],
				{ cwd: ws.root, okCodes: [0, 1] },
			);
			if (!res.stdout.trim()) return [];
			return parseFlawfinderSarif(
				yield* parseJson(res.stdout, "flawfinder"),
				ws.root,
			);
		}),
});
