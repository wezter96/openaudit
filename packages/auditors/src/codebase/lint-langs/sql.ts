import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
	defineAuditor,
	type FindingInput,
	type JsonObject,
	type JsonValue,
	requireTool,
	requireWorkspace,
	skip,
} from "@openaudit/core";
import { Effect } from "effect";

import { arr, num, parseJson, str } from "../../tool";
import { extOf, isRecord, kebab, truncate } from "../util";
import { dedupe, type FilePath, inRoot, run, withTempDir } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                  SQLFluff                                  */
/* -------------------------------------------------------------------------- */

const ID = "code.sqlfluff";

const toSqlfluffFinding = (v: JsonObject, file: FilePath): FindingInput => {
	const code = str(v.code) ?? "sql";
	const desc = (str(v.description) ?? code).replace(/\s+/g, " ").trim();
	const isParseError = code === "PRS";
	return {
		ruleId: `${ID}/${kebab(code)}`,
		title: truncate(desc.replace(/\.$/, ""), 100),
		severity: isParseError ? "medium" : "low",
		category: isParseError ? "reliability" : "maintainability",
		message: `${desc} (sqlfluff: ${code})`,
		location: {
			file,
			line: num(v.start_line_no) ?? num(v.line_no),
			column: num(v.start_line_pos) ?? num(v.line_pos),
		},
		remediation:
			"Fix the SQL lint or syntax issue, or run `sqlfluff fix` to auto-format.",
		references: ["https://docs.sqlfluff.com/en/stable/reference/rules.html"],
		confidence: "high",
		tags: ["sql", code.toLowerCase()],
	};
};

/** Parses `sqlfluff lint --format json` output. */
export const parseSqlfluffReport = (
	json: JsonValue | undefined,
	root: FilePath,
): FindingInput[] => {
	const findings: FindingInput[] = [];
	for (const entry of arr(json)) {
		if (!isRecord(entry)) continue;
		const file = inRoot(root, str(entry.filepath));
		if (!file) continue;
		for (const v of arr(entry.violations)) {
			if (isRecord(v)) findings.push(toSqlfluffFinding(v, file));
		}
	}
	return dedupe(findings);
};

/** `sqlfluff lint` that reads only our config, never the target's, and never templates. */
export const sqlfluffCommand = (
	bin: string,
	cfg: string,
	root: string,
): string[] => [
	bin,
	"lint",
	"--format",
	"json",
	"--nocolor",
	"--ignore-local-config",
	"--config",
	cfg,
	"--templater",
	"raw",
	"--dialect",
	"ansi",
	"--",
	root,
];

export const sqlfluff = defineAuditor({
	id: ID,
	title: "SQLFluff SQL linter",
	description:
		"Runs `sqlfluff lint --format json` over SQL files (`.sql`). Pure static analysis: never connects to a database or executes queries, ignores project `.sqlfluff` configs and uses the raw templater, so no project code runs.",
	categories: ["maintainability", "reliability"],
	targets: ["codebase"],
	engine: "external",
	tool: "sqlfluff",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => extOf(f) === "sql"))
				return yield* skip("No SQL (.sql) files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"sqlfluff",
				"Install: pipx install sqlfluff (or brew install sqlfluff).",
			);
			return yield* withTempDir((tmp) =>
				Effect.gen(function* () {
					// The target's `.sqlfluff` files are ignored and the raw templater is
					// forced: the jinja and python templaters can import project code
					// (`library_path`, macros), which would run it.
					const cfg = join(tmp, "sqlfluff.cfg");
					yield* Effect.promise(() =>
						writeFile(
							cfg,
							"[sqlfluff]\ndialect = ansi\ntemplater = raw\n",
							"utf8",
						),
					);
					const res = yield* run(
						ctx,
						sqlfluffCommand(bin, cfg, ws.absolute(".")),
						// 0 = clean, 1 = lint violations found.
						{ cwd: tmp, okCodes: [0, 1] },
					);
					if (!res.stdout.trim()) return [];
					return parseSqlfluffReport(
						yield* parseJson(res.stdout, "sqlfluff"),
						ws.root,
					);
				}),
			);
		}),
});
