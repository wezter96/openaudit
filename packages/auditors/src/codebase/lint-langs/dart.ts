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

import { kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, manifestDirs, run } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                dart analyze                                */
/* -------------------------------------------------------------------------- */

const ID = "code.dart-analyze";

const DART_SEVERITY = new Map<string, Severity>([
	["ERROR", "high"],
	["WARNING", "medium"],
	["INFO", "info"],
]);

const RELIABILITY_SEVERITIES = new Set(["ERROR", "WARNING"]);
const RELIABILITY_TYPES = new Set(["COMPILE_TIME_ERROR", "STATIC_WARNING"]);

const DART_CATEGORY = (severity: string, type: string): Category =>
	RELIABILITY_SEVERITIES.has(severity) || RELIABILITY_TYPES.has(type)
		? "reliability"
		: "maintainability";

const positiveInt = (raw: string): number | undefined => {
	const n = Number.parseInt(raw, 10);
	return Number.isFinite(n) && n > 0 ? n : undefined;
};

/** Splits a `dart analyze --format=machine` line on unescaped `|` separators. */
const splitMachineLine = (line: string): string[] => {
	const parts: string[] = [];
	let cur = "";
	for (let i = 0; i < line.length; i++) {
		const ch = line[i] ?? "";
		if (ch === "\\" && line[i + 1] === "|") {
			cur += "|";
			i++;
			continue;
		}
		if (ch === "|") {
			parts.push(cur);
			cur = "";
			continue;
		}
		cur += ch;
	}
	parts.push(cur);
	return parts;
};

interface DartRow {
	readonly severity: Severity;
	readonly sevKey: string;
	readonly type: string;
	readonly code: string;
	readonly file: FilePath;
	readonly prefix: FilePath;
	readonly lineStr: string;
	readonly colStr: string;
	readonly message: string;
}

const buildDartFinding = (row: DartRow): FindingInput => ({
	ruleId: `${ID}/${kebab(row.code)}`,
	title: truncate(row.message.replace(/\.$/, ""), 100),
	severity: row.severity,
	category: DART_CATEGORY(row.sevKey, row.type.toUpperCase()),
	message: `${row.message} (dart analyze: ${row.code})`,
	location: {
		file: row.prefix ? `${row.prefix}/${row.file}` : row.file,
		line: positiveInt(row.lineStr),
		column: positiveInt(row.colStr),
	},
	remediation:
		"Fix the analyzer diagnostic, or document a scoped `// ignore: <lint>` comment if intentional.",
	references: [`https://dart.dev/tools/linter-rules/${row.code.toLowerCase()}`],
	confidence: "high",
	tags: ["dart", ...(row.type ? [`dart-${kebab(row.type)}`] : [])],
});

const parseDartLine = (
	raw: string,
	root: FilePath,
	prefix: FilePath,
): FindingInput | undefined => {
	const line = raw.trim();
	const parts = line ? splitMachineLine(line) : [];
	if (parts.length < 8) return undefined;
	const [
		sevRaw = "",
		type = "",
		code = "",
		filePath = "",
		lineStr = "",
		colStr = "",
		,
		...rest
	] = parts;
	const sevKey = sevRaw.toUpperCase();
	const severity = DART_SEVERITY.get(sevKey);
	if (!severity || !code) return undefined;
	const file = inRoot(root, filePath);
	if (!file) return undefined;
	return buildDartFinding({
		severity,
		sevKey,
		type,
		code,
		file,
		prefix,
		lineStr,
		colStr,
		message: rest.join("|").trim() || code,
	});
};

/**
 * Parses `dart analyze --format=machine` output:
 * `SEVERITY|TYPE|ERROR_CODE|FILE_PATH|LINE|COLUMN|LENGTH|MESSAGE`
 */
export const parseDartAnalyzeOutput = (
	stdout: string,
	root: FilePath,
	prefix: FilePath = "",
): FindingInput[] => {
	const findings: FindingInput[] = [];
	for (const raw of stdout.split("\n")) {
		const finding = parseDartLine(raw, root, prefix);
		if (finding) findings.push(finding);
	}
	return dedupe(findings);
};

export const dartAnalyze = defineAuditor({
	id: ID,
	title: "Dart analyzer",
	description:
		"Runs `dart analyze --format=machine` on Dart and Flutter packages (`pubspec.yaml`). Static analysis only: never runs `dart pub get` or executes target code.",
	categories: ["reliability", "maintainability"],
	targets: ["codebase"],
	engine: "external",
	tool: "dart",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			const packages = manifestDirs(files, "pubspec.yaml", true);
			if (packages.length === 0)
				return yield* skip("No pubspec.yaml in the workspace");
			const bin = yield* requireTool(
				ctx,
				"dart",
				"Install the Dart SDK: https://dart.dev/get-dart (or brew install dart-sdk).",
			);
			const findings: FindingInput[] = [];
			for (const dir of packages) {
				const cwd = ws.absolute(dir || ".");
				const res = yield* run(ctx, [bin, "analyze", "--format=machine", cwd], {
					cwd,
					// 0 = clean, 1 = infos, 2 = warnings, 3 = errors.
					okCodes: [0, 1, 2, 3],
				});
				findings.push(...parseDartAnalyzeOutput(res.stdout, cwd, dir));
			}
			return dedupe(findings);
		}),
});
