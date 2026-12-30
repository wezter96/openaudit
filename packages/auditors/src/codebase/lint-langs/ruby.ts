import { writeFile } from "node:fs/promises";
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
/*                                  RuboCop                                   */
/* -------------------------------------------------------------------------- */

const ID = "code.rubocop";

const RUBOCOP_SEVERITY = new Map<string, Severity>([
	["fatal", "high"],
	["error", "medium"],
	["warning", "low"],
	["convention", "info"],
	["refactor", "info"],
	["info", "info"],
]);

const RELIABILITY_SEVS = new Set(["fatal", "error"]);

const rubocopCategory = (cop: string, severity: string): Category => {
	if (cop.startsWith("Security/")) return "security";
	if (cop.startsWith("Lint/") || RELIABILITY_SEVS.has(severity))
		return "reliability";
	return "maintainability";
};

const toRubocopFinding = (
	offense: JsonObject,
	file: FilePath,
): FindingInput => {
	const cop = str(offense.cop_name) ?? "offense";
	const rawMsg = (str(offense.message) ?? cop).replace(/\s+/g, " ").trim();
	const sevKey = (str(offense.severity) ?? "warning").toLowerCase();
	const severity =
		cop.startsWith("Security/") && sevKey !== "fatal"
			? "medium"
			: (RUBOCOP_SEVERITY.get(sevKey) ?? "low");
	const loc = isRecord(offense.location) ? offense.location : undefined;
	return {
		ruleId: `${ID}/${kebab(cop.replace(/\//g, "-"))}`,
		title: truncate(rawMsg.replace(/\.$/, ""), 100),
		severity,
		category: rubocopCategory(cop, sevKey),
		message: `${rawMsg} (rubocop: ${cop})`,
		location: {
			file,
			line: num(loc?.start_line) ?? num(loc?.line),
			column: num(loc?.start_column) ?? num(loc?.column),
		},
		remediation:
			"Fix the RuboCop offense, or run `rubocop -a` for safe autocorrections.",
		references: ["https://docs.rubocop.org/rubocop/cops.html"],
		confidence: "high",
		tags: ["ruby", kebab(cop.split("/")[0] ?? "rubocop")],
	};
};

/** Parses `rubocop --format json` output. */
export const parseRubocopReport = (
	json: JsonValue | undefined,
	root: FilePath,
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const entry of arr(json.files)) {
		if (!isRecord(entry)) continue;
		const file = inRoot(root, str(entry.path));
		if (!file) continue;
		for (const offense of arr(entry.offenses)) {
			if (isRecord(offense)) findings.push(toRubocopFinding(offense, file));
		}
	}
	return dedupe(findings);
};

export const rubocop = defineAuditor({
	id: ID,
	title: "RuboCop Ruby lint & security",
	description:
		"Runs `rubocop --format json` over Ruby files (`.rb`) with a clean scratch config (`--no-server`) so project `.rubocop.yml` `require:` hooks cannot execute target Ruby code.",
	categories: ["security", "reliability", "maintainability"],
	targets: ["codebase"],
	engine: "external",
	tool: "rubocop",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => extOf(f) === "rb"))
				return yield* skip("No Ruby (.rb) files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"rubocop",
				"Install: gem install rubocop (or brew install rubocop).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					// Explicit minimal config prevents RuboCop from loading target
					// `.rubocop.yml` files that could `require:` arbitrary Ruby code.
					const cfg = join(tmp, "rubocop.yml");
					yield* Effect.promise(() =>
						writeFile(cfg, "AllCops:\n  NewCops: disable\n", "utf8"),
					);
					const res = yield* run(
						ctx,
						[
							bin,
							"--format",
							"json",
							"--no-server",
							"--cache",
							"false",
							"--config",
							cfg,
							ws.absolute("."),
						],
						// 0 = clean, 1 = offenses found.
						{ cwd: tmp, okCodes: [0, 1] },
					);
					if (!res.stdout.trim()) return [];
					return parseRubocopReport(
						yield* parseJson(res.stdout, "rubocop"),
						ws.root,
					);
				}),
			);
		}),
});
