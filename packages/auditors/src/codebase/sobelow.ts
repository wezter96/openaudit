import {
	type Confidence,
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
import { cweUrl, isRecord, kebab, owaspUrl, truncate } from "./util";

/* -------------------------------------------------------------------------- */
/*                                  Sobelow                                   */
/* -------------------------------------------------------------------------- */

const ID = "code.sobelow";

const SOBELOW_BUCKETS: ReadonlyArray<{
	readonly key: string;
	readonly severity: Severity;
	readonly confidence: Confidence;
}> = [
	{ key: "high_confidence", severity: "high", confidence: "high" },
	{ key: "medium_confidence", severity: "medium", confidence: "medium" },
	{ key: "low_confidence", severity: "low", confidence: "low" },
];

const SOBELOW_META: ReadonlyArray<{
	readonly prefix: string;
	readonly cwe: number;
	readonly owasp: string;
}> = [
	{ prefix: "SQL.", cwe: 89, owasp: "a03" },
	{ prefix: "XSS.", cwe: 79, owasp: "a03" },
	{ prefix: "CI.", cwe: 78, owasp: "a03" },
	{ prefix: "RCE.", cwe: 94, owasp: "a03" },
	{ prefix: "Traversal.", cwe: 22, owasp: "a01" },
	{ prefix: "Config.HTTPS", cwe: 319, owasp: "a02" },
	{ prefix: "Config.CSRF", cwe: 352, owasp: "a01" },
	{ prefix: "Config.Headers", cwe: 693, owasp: "a05" },
	{ prefix: "Config.Secrets", cwe: 798, owasp: "a02" },
	{ prefix: "Misc.BinToTerm", cwe: 502, owasp: "a08" },
	{ prefix: "DOS.", cwe: 400, owasp: "a05" },
];

const metaFor = (type: string) =>
	SOBELOW_META.find((m) => type.startsWith(m.prefix));

const ruleSlug = (type: string): string => {
	const head = type.split(":")[0]?.trim() || type;
	return kebab(head.replace(/\./g, "-"));
};

const toSobelowFinding = (
	item: JsonObject,
	bucket: (typeof SOBELOW_BUCKETS)[number],
	root: string,
): FindingInput => {
	const type = str(item.type) ?? "finding";
	const file = relPath(root, str(item.file));
	const line = num(item.line);
	const meta = metaFor(type);
	return {
		ruleId: `${ID}/${ruleSlug(type)}`,
		title: truncate(type, 100),
		severity: bucket.severity,
		category: "security",
		message: `Sobelow flagged ${type}${file ? ` in ${file}` : ""}.`,
		location: file ? { file, line } : undefined,
		remediation:
			"Review the Elixir/Phoenix code for the reported security class and apply parameterized queries, safe escaping, or hardened Phoenix config.",
		references: [
			"https://github.com/nccgroup/sobelow",
			...(meta ? [cweUrl(meta.cwe), owaspUrl(meta.owasp)] : []),
		],
		confidence: bucket.confidence,
		tags: [
			"elixir",
			...(meta ? [`cwe-${meta.cwe}`, `owasp-${meta.owasp}`] : []),
		],
	};
};

/** Parses `mix sobelow --format json` output. */
export const parseSobelowReport = (
	json: JsonValue | undefined,
	root: string,
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const rootFindings = isRecord(json.findings) ? json.findings : json;
	const out: FindingInput[] = [];
	for (const bucket of SOBELOW_BUCKETS) {
		for (const item of arr(rootFindings[bucket.key])) {
			if (isRecord(item)) out.push(toSobelowFinding(item, bucket, root));
		}
	}
	return out;
};

export const sobelow = defineAuditor({
	id: ID,
	title: "Sobelow Elixir/Phoenix SAST",
	description:
		"Runs `mix sobelow --format json` on Elixir/Phoenix projects (`mix.exs`). Opt-in because `mix` evaluates `mix.exs` in the target repository.",
	categories: ["security"],
	targets: ["codebase"],
	engine: "external",
	tool: "mix",
	defaultEnabled: false,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			if (!files.some((f) => f === "mix.exs" || f.endsWith("/mix.exs")))
				return yield* skip("No mix.exs in the workspace");
			const bin = yield* requireTool(
				ctx,
				"mix",
				'Install Elixir/Mix and Sobelow: mix archive.install hex sobelow (or add {:sobelow, "~> 0.13", only: [:dev, :test], runtime: false}).',
			);
			const res = yield* runCommand(ctx, [bin, "sobelow", "--format", "json"], {
				cwd: ws.root,
				okCodes: [0, 1],
			});
			if (!res.stdout.trim()) return [];
			return parseSobelowReport(
				yield* parseJson(res.stdout, "sobelow"),
				ws.root,
			);
		}),
});
