import {
	type Category,
	defineAuditor,
	type FindingInput,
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
/*                                 SwiftLint                                  */
/* -------------------------------------------------------------------------- */

const ID = "code.swiftlint";

const RELIABILITY_RULES = new Set([
	"force_cast",
	"force_try",
	"force_unwrapping",
	"implicitly_unwrapped_optional",
	"fatal_error_message",
	"weak_delegate",
	"unowned_variable_capture",
	"discarded_notification_center_observer",
	"strong_iboutlet",
]);

const swiftlintSeverity = (
	level: string | undefined,
	rule: string,
): Severity => {
	const upper = (level ?? "").toUpperCase();
	if (upper === "ERROR") return RELIABILITY_RULES.has(rule) ? "high" : "medium";
	return RELIABILITY_RULES.has(rule) ? "medium" : "low";
};

const swiftlintCategory = (rule: string): Category =>
	RELIABILITY_RULES.has(rule) ? "reliability" : "maintainability";

/** Parses `swiftlint lint --reporter json` output. */
export const parseSwiftLintReport = (
	json: JsonValue | undefined,
	root: FilePath,
): FindingInput[] =>
	dedupe(
		arr(json).flatMap((item): FindingInput[] => {
			if (!isRecord(item)) return [];
			const file = inRoot(root, str(item.file));
			if (!file) return [];
			const rule = str(item.rule_id) ?? "lint";
			const reason = str(item.reason) ?? str(item.type) ?? rule;
			const severity = swiftlintSeverity(str(item.severity), rule);
			return [
				{
					ruleId: `${ID}/${kebab(rule)}`,
					title: truncate(reason.replace(/\.$/, ""), 100),
					severity,
					category: swiftlintCategory(rule),
					message: `${reason} (SwiftLint: ${rule})`,
					location: {
						file,
						line: num(item.line),
						column: num(item.character),
					},
					remediation:
						"Fix the SwiftLint violation, or silence a justified exception with `// swiftlint:disable:next <rule>`.",
					references: [`https://realm.github.io/SwiftLint/${rule}.html`],
					confidence: "high",
					tags: ["swift", `swiftlint-${kebab(rule)}`],
				},
			];
		}),
	);

export const swiftlint = defineAuditor({
	id: ID,
	title: "SwiftLint analysis",
	description:
		"Runs `swiftlint lint --reporter json` on Swift projects (`.swift` files or `Package.swift`). Pure static analysis: runs from a temp directory with `--no-cache` and never compiles or executes target code.",
	categories: ["maintainability", "reliability"],
	targets: ["codebase"],
	engine: "external",
	tool: "swiftlint",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			const hasSwift = files.some(
				(f) =>
					extOf(f) === "swift" ||
					f === "Package.swift" ||
					f.endsWith("/Package.swift"),
			);
			if (!hasSwift) return yield* skip("No Swift files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"swiftlint",
				"Install: brew install swiftlint (or see https://github.com/realm/SwiftLint).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					const res = yield* run(
						ctx,
						[
							bin,
							"lint",
							"--reporter",
							"json",
							"--quiet",
							"--no-cache",
							ws.absolute("."),
						],
						// 0 = clean, 2 = serious violations, 3 = strict warnings.
						{ cwd: tmp, okCodes: [0, 2, 3] },
					);
					if (!res.stdout.trim()) return [];
					return parseSwiftLintReport(
						yield* parseJson(res.stdout, "swiftlint"),
						ws.root,
					);
				}),
			);
		}),
});
