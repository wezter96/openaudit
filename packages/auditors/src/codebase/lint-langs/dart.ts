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

const DART_SEVERITY: Record<string, Severity> = {
	ERROR: "high",
	WARNING: "medium",
	INFO: "info",
};

const DART_CATEGORY = (severity: string, type: string): Category =>
	severity === "ERROR" ||
	severity === "WARNING" ||
	type === "COMPILE_TIME_ERROR" ||
	type === "STATIC_WARNING"
		? "reliability"
		: "maintainability";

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
		const line = raw.trim();
		if (!line) continue;
		const parts = splitMachineLine(line);
		if (parts.length < 8) continue;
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
		const severity = DART_SEVERITY[sevRaw.toUpperCase()];
		if (!severity || !code) continue;
		const file = inRoot(root, filePath);
		if (!file) continue;
		const message = rest.join("|").trim() || code;
		const lineNo = Number.parseInt(lineStr, 10);
		const colNo = Number.parseInt(colStr, 10);
		findings.push({
			ruleId: `${ID}/${kebab(code)}`,
			title: truncate(message.replace(/\.$/, ""), 100),
			severity,
			category: DART_CATEGORY(sevRaw.toUpperCase(), type.toUpperCase()),
			message: `${message} (dart analyze: ${code})`,
			location: {
				file: prefix ? `${prefix}/${file}` : file,
				line: Number.isFinite(lineNo) && lineNo > 0 ? lineNo : undefined,
				column: Number.isFinite(colNo) && colNo > 0 ? colNo : undefined,
			},
			remediation:
				"Fix the analyzer diagnostic, or document a scoped `// ignore: <lint>` comment if intentional.",
			references: [`https://dart.dev/tools/linter-rules/${code.toLowerCase()}`],
			confidence: "high",
			tags: ["dart", ...(type ? [`dart-${kebab(type)}`] : [])],
		});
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
