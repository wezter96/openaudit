import { readFile } from "node:fs/promises";
import { join } from "node:path";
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

import { arr, num, parseJson, str } from "../../tool";
import { extOf, isRecord, kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, run, withTempDir } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                   detekt                                   */
/* -------------------------------------------------------------------------- */

const ID = "code.detekt";

const DETEKT_SEVERITY = new Map<string, Severity>([
	["error", "medium"],
	["warning", "low"],
	["note", "info"],
]);

const RELIABILITY_MARKERS = ["potential-bugs", "exceptions", "coroutines"];

const detektCategory = (ruleId: string): Category => {
	const lower = ruleId.toLowerCase();
	if (RELIABILITY_MARKERS.some((m) => lower.includes(m))) return "reliability";
	if (lower.includes("performance")) return "performance";
	return "maintainability";
};

const ruleNameOf = (ruleId: string): string => {
	const parts = ruleId.split(".");
	return parts[parts.length - 1] || ruleId;
};

const recordProp = (
	obj: JsonObject | undefined,
	key: string,
): JsonObject | undefined => {
	const val = obj?.[key];
	return isRecord(val) ? val : undefined;
};

const locationOf = (
	result: JsonObject,
	root: FilePath,
):
	| { file: FilePath; line?: number | undefined; column?: number | undefined }
	| undefined => {
	const first = arr(result.locations).find(isRecord);
	const phys = recordProp(first, "physicalLocation");
	const uri = str(recordProp(phys, "artifactLocation")?.uri)?.replace(
		/^file:\/\//,
		"",
	);
	const file = inRoot(root, uri);
	if (!file) return undefined;
	const region = recordProp(phys, "region");
	return {
		file,
		line: num(region?.startLine),
		column: num(region?.startColumn),
	};
};

const toDetektFinding = (
	item: JsonObject,
	root: FilePath,
): FindingInput | undefined => {
	const loc = locationOf(item, root);
	if (!loc) return undefined;
	const fullRule = str(item.ruleId) ?? "finding";
	const shortRule = ruleNameOf(fullRule);
	const message = str(recordProp(item, "message")?.text) ?? shortRule;
	const level = (str(item.level) ?? "warning").toLowerCase();
	return {
		ruleId: `${ID}/${kebab(shortRule)}`,
		title: truncate(message.replace(/\.$/, ""), 100),
		severity: DETEKT_SEVERITY.get(level) ?? "low",
		category: detektCategory(fullRule),
		message: `${message} (detekt: ${fullRule})`,
		location: loc,
		remediation:
			'Fix the detekt finding, or suppress a justified case with `@Suppress("<Rule>")`.',
		references: ["https://detekt.dev/docs/rules/"],
		confidence: "high",
		tags: ["kotlin"],
	};
};

/** Parses SARIF 2.1.0 JSON emitted by `detekt --report sarif:<path>`. */
export const parseDetektSarif = (
	json: JsonValue | undefined,
	root: FilePath,
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const r of arr(json.runs)) {
		if (!isRecord(r)) continue;
		for (const item of arr(r.results)) {
			if (!isRecord(item)) continue;
			const finding = toDetektFinding(item, root);
			if (finding) findings.push(finding);
		}
	}
	return dedupe(findings);
};

export const detekt = defineAuditor({
	id: ID,
	title: "detekt Kotlin analysis",
	description:
		"Runs `detekt` over Kotlin sources (`.kt`) using built-in rules only (no project plugins or Gradle build), writing SARIF output to a temp file.",
	categories: ["maintainability", "reliability", "performance"],
	targets: ["codebase"],
	engine: "external",
	tool: "detekt",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => extOf(f) === "kt"))
				return yield* skip("No Kotlin (.kt) files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"detekt",
				"Install: brew install detekt (or download detekt-cli from https://detekt.dev).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const reportPath = join(tmp, "detekt.sarif");
					yield* run(
						ctx,
						[
							bin,
							"--input",
							ws.absolute("."),
							"--report",
							`sarif:${reportPath}`,
						],
						// 0 = clean, 2 = maxIssues reached / findings reported.
						{ cwd: tmp, okCodes: [0, 2] },
					);
					const text = yield* Effect.promise(() =>
						readFile(reportPath, "utf8").catch(() => ""),
					);
					if (!text.trim()) return [];
					return parseDetektSarif(yield* parseJson(text, "detekt"), ws.root);
				}),
			);
		}),
});
