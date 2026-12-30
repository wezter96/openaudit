/**
 * Collects everything the site is built from, so no page hand-copies a fact
 * that lives elsewhere in the repository:
 *
 * - src/generated/*.json: the auditor registry, playbooks, CLI help, config
 *   schema and GitHub Action inputs, read from the real sources.
 * - public/report/: openaudit's audit of this repository. Reuses an existing
 *   report, e.g. one CI just wrote, or runs the audit when there is none.
 *   `--fresh` always re-runs it. The page and its files are rendered from the
 *   report's JSON by core's toHostedHtml: a small index.html that loads its
 *   style and script as files and links the downloads next to it (the HTML
 *   download is the self-contained page `--format html` writes).
 * - public/schema/: the config and report JSON Schemas, as printed by
 *   `openaudit schema`. `openaudit init` points configs at
 *   https://openaudit.se/schema/config.json, so this path is a public contract.
 * - public/openapi.json: the self-hosted HTTP API's OpenAPI document,
 *   generated from its router (packages/api).
 *
 * `--data-only` writes src/generated and nothing else (for type checks).
 */
import { copyFile, mkdir, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";
import * as Agent from "../../../packages/agent/src/index";
import { openApiDocument } from "../../../packages/api/src/openapi";
import type { Finding, Report } from "../../../packages/core/src/model";
import { toHostedHtml } from "../../../packages/core/src/reporters/html";
import { gradeFor, scoreFor } from "../../../packages/core/src/scoring";
import { allAuditors } from "../../cli/src/audit";
import {
	CONFIG_SCHEMA_URL,
	DEFAULT_CONFIG,
	restrictUntrusted,
} from "../../cli/src/config";

const site = join(import.meta.dir, "..");
const repo = join(site, "..", "..");
const bin = join(repo, "apps", "cli", "src", "bin.ts");
const generated = join(site, "src", "generated");
const reportDir = join(site, "public", "report");
const args = new Set(process.argv.slice(2));

const writeJson = (name: string, value: unknown) =>
	Bun.write(join(generated, name), `${JSON.stringify(value, null, "\t")}\n`);

const cli = async (...argv: string[]): Promise<string> => {
	const proc = Bun.spawn(["bun", bin, ...argv], {
		cwd: repo,
		stdout: "pipe",
		stderr: "pipe",
		env: { ...process.env, NO_COLOR: "1" },
	});
	const [out, code] = await Promise.all([
		new Response(proc.stdout).text(),
		proc.exited,
	]);
	if (code !== 0) throw new Error(`openaudit ${argv.join(" ")} exited ${code}`);
	return out;
};

await mkdir(generated, { recursive: true });

/* ------------------------------ registry ---------------------------------- */

const auditors = allAuditors().map((a) => ({
	id: a.id,
	title: a.title,
	description: a.description,
	engine: a.engine,
	tool: a.tool ?? null,
	categories: [...a.categories],
	targets: [...a.targets],
	network: a.network === true,
	// Agentic auditors only run with --agentic, so they are opt-in too.
	optIn: a.engine === "agentic" || a.defaultEnabled === false,
}));
const playbooks = Agent.playbooks.map((p) => ({
	id: p.id,
	title: p.title,
	summary: p.summary,
	categories: [...p.categories],
	targets: [...p.targets],
	needs: [...p.needs],
}));
await writeJson("registry.json", { auditors, playbooks });
// The full procedures, for the remote MCP server's get_auditor.
await writeJson(
	"playbooks.json",
	Object.fromEntries(
		Agent.playbooks.map((p) => [p.id, Agent.renderPlaybook(p)]),
	),
);
const cliVersion = (
	(await Bun.file(join(repo, "apps", "cli", "package.json")).json()) as {
		version: string;
	}
).version;
await writeJson("version.json", { cli: cliVersion });

/* ------------------------------- CLI help --------------------------------- */

const subcommands = ["audit", "list", "doctor", "init", "mcp", "schema"];
const [rootHelp, configSchema, ...subHelps] = await Promise.all([
	cli("--help"),
	cli("schema", "config"),
	...subcommands.map((s) => cli(s, "--help")),
]);
const help: Record<string, string> = { openaudit: rootHelp };
for (let i = 0; i < subcommands.length; i++) {
	const name = subcommands[i];
	const text = subHelps[i];
	if (name !== undefined && text !== undefined) help[name] = text;
}
await writeJson("cli-help.json", help);

/* ----------------------------- configuration ------------------------------ */

const schema = JSON.parse(configSchema);
// Which keys survive when the config is found inside the audited target.
const everything = {
	only: ["x"],
	exclude: ["x"],
	categories: ["security"],
	failOn: "high",
	ignore: { rules: ["x"], paths: ["x"], fingerprints: ["x"] },
	options: Object.fromEntries(
		Object.keys(schema.properties?.options?.properties ?? {}).map((k) => [
			k,
			true,
		]),
	),
} as const;
// SAFETY: prepare.ts passes a synthetic config marking every schema option key truthy to list trusted-only keys.
const { ignored } = restrictUntrusted(
	everything as Parameters<typeof restrictUntrusted>[0],
);
await writeJson("config.json", {
	schema,
	schemaUrl: CONFIG_SCHEMA_URL,
	defaults: DEFAULT_CONFIG,
	trustedOnly: ignored,
});

/* ---------------------------- GitHub Action ------------------------------- */

// SAFETY: enclosing check guarantees the runtime value matches the asserted type.
const action = parseYaml(await Bun.file(join(repo, "action.yml")).text()) as {
	description: string;
	inputs: Record<string, { description: string; default?: string }>;
	outputs: Record<string, { description: string }>;
};
await writeJson("action.json", {
	description: action.description,
	inputs: Object.entries(action.inputs).map(([name, v]) => ({
		name,
		description: v.description.trim(),
		default: v.default ?? "",
	})),
	outputs: Object.entries(action.outputs).map(([name, v]) => ({
		name,
		description: v.description.trim(),
	})),
});

/* -------------------------------- scoring --------------------------------- */

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const fake = (severity: (typeof SEVERITIES)[number], n = 1): Finding[] =>
	Array.from({ length: n }, (_, i) => ({
		ruleId: "doc/sample",
		title: "sample",
		severity,
		category: "security",
		message: "sample",
		auditor: "doc",
		fingerprint: `sample-${severity}-${i}`,
	}));
const bands: { grade: string; min: number }[] = [];
for (let s = 100; s >= 0; s--) {
	const g = gradeFor(s);
	const last = bands.at(-1);
	if (last?.grade === g) last.min = s;
	else bands.push({ grade: g, min: s });
}
// The penalty per severity, read from the source so the docs quote it exactly.
const scoringSource = await Bun.file(
	join(repo, "packages", "core", "src", "scoring.ts"),
).text();
const weightsBlock =
	/const WEIGHTS[^{]*\{([^}]*)\}/.exec(scoringSource)?.[1] ?? "";
const weights = Object.fromEntries(
	[...weightsBlock.matchAll(/(\w+):\s*(\d+)/g)].map((m) => [
		m[1],
		Number(m[2]),
	]),
);
await writeJson("scoring.json", {
	weights,
	examples: [
		...SEVERITIES.map((s) => ({ severity: s, n: 1 })),
		{ severity: "low" as const, n: 10 },
		{ severity: "high" as const, n: 3 },
	].map(({ severity, n }) => {
		const score = scoreFor(fake(severity, n));
		return { severity, n, score, grade: gradeFor(score) };
	}),
	bands,
});

/* ------------------------------ HTTP API ---------------------------------- */

// The API is self-hosted only: the server is the default local address
// (`bun run dev:server`, Bun's default port), never openaudit.se.
const openapi = await openApiDocument({
	version: cliVersion,
	servers: [
		{
			url: "http://localhost:3000/api-reference",
			description:
				"Self-hosted: your own apps/server, which is also your sandbox (`bun run dev:server`, port 3000 unless PORT is set; see https://openaudit.se/docs/sandbox/)",
		},
	],
});
await writeJson("openapi.json", openapi);

/* ------------------------------ self-audit -------------------------------- */

const reportJson = join(reportDir, "openaudit-report.json");
const summaryOf = async () => {
	const file = Bun.file(reportJson);
	if (!(await file.exists())) return { available: false as const };
	// SAFETY: openaudit-report.json is produced by openaudit's own JSON reporter (Report contract).
	const r = (await file.json()) as Report;
	return {
		available: true as const,
		version: r.tool.version,
		finishedAt: r.finishedAt,
		durationMs: r.durationMs,
		kinds: [...r.target.kinds],
		score: r.summary.score,
		grade: r.summary.grade,
		counts: r.summary.counts,
		auditors: r.summary.auditors,
		categories: r.summary.categories.map(
			({ category, score, grade, counts }) => ({
				category,
				score,
				grade,
				counts,
			}),
		),
	};
};

if (!args.has("--data-only")) {
	const exists = await Bun.file(reportJson).exists();
	if (args.has("--fresh") || !exists) {
		await rm(reportDir, { recursive: true, force: true });
		console.log("site: auditing the repository for /report/ …");
		const proc = Bun.spawn(
			[
				"bun",
				bin,
				".",
				"--format",
				"html,json,sarif,markdown",
				"--out",
				reportDir,
				"--fail-on",
				"none",
				"--quiet",
			],
			{ cwd: repo, stdout: "inherit", stderr: "inherit" },
		);
		if ((await proc.exited) !== 0) throw new Error("self-audit failed");
	}
	// Served at /report/ as well as under its own name, byte for byte.
	// SAFETY: parsed JSON payload conforms to the expected boundary shape.
	const report = (await Bun.file(reportJson).json()) as Report;
	for (const file of toHostedHtml(report))
		await Bun.write(join(reportDir, file.name), file.content);

	// Published at stable URLs for editors: keep these paths.
	const schemas = join(site, "public", "schema");
	await mkdir(schemas, { recursive: true });
	await Bun.write(join(schemas, "config.json"), configSchema);
	await Bun.write(
		join(schemas, "report-v1.json"),
		await cli("schema", "report"),
	);

	await Bun.write(
		join(site, "public", "openapi.json"),
		`${JSON.stringify(openapi, null, "\t")}\n`,
	);

	const shots = join(site, "public", "img");
	await mkdir(shots, { recursive: true });
	for (const f of await readdir(join(repo, "docs", "assets"))) {
		if (f.startsWith("report-")) {
			await copyFile(join(repo, "docs", "assets", f), join(shots, f));
		}
	}
}
const summary = await summaryOf();
await writeJson("self-audit.json", summary);
// The landing page shows this score; say so loudly when it isn't clean.
if (summary.available) {
	const open = Object.entries(summary.counts)
		.filter(([severity]) => severity !== "info")
		.reduce((n, [, count]) => n + count, 0);
	if (open > 0) {
		console.warn(
			`\n  ⚠ site: the self-audit in public/report has ${open} finding(s) above info (score ${summary.score}, grade ${summary.grade}).\n    The landing page will show it. Run \`bun scripts/prepare.ts --fresh\` on a clean tree to refresh.\n`,
		);
	}
}

console.log(
	`site: ${auditors.length} auditors, ${playbooks.length} playbooks, ${Object.keys(help).length} help pages`,
);
