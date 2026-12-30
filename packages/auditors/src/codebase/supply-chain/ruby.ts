import { dirname } from "node:path";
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

import { arr, parseJson, severityOf, str } from "../../tool";
import { isRecord } from "../util";
import { type FilePath, strings } from "./report";
import { baseOf, findFiles, run, vulnFinding } from "./shared";

/* -------------------------------------------------------------------------- */
/*                               bundler-audit                                */
/* -------------------------------------------------------------------------- */

const ID = "code.bundler-audit";

const advisoryIdOf = (adv: JsonObject): string => {
	const cve = str(adv.cve);
	if (cve) return cve.startsWith("CVE-") ? cve : `CVE-${cve}`;
	const ghsa = str(adv.ghsa);
	if (ghsa) return ghsa.startsWith("GHSA-") ? ghsa : `GHSA-${ghsa}`;
	return str(adv.id) ?? "ruby-advisory";
};

const toBundlerFinding = (
	entry: JsonObject,
	file: FilePath,
): FindingInput | undefined => {
	if (entry.type !== "unpatched_gem") return undefined;
	const gem = isRecord(entry.gem) ? entry.gem : undefined;
	const adv = isRecord(entry.advisory) ? entry.advisory : undefined;
	if (!gem || !adv) return undefined;
	const name = str(gem.name) ?? "unknown";
	const id = advisoryIdOf(adv);
	const aliases = [str(adv.cve), str(adv.ghsa), str(adv.osvdb)].filter(
		(v): v is string => Boolean(v && v !== id),
	);
	const url = str(adv.url);
	return vulnFinding({
		auditor: ID,
		name,
		version: str(gem.version),
		ecosystem: "RubyGems",
		id,
		aliases,
		summary: str(adv.title) ?? `Known vulnerability in ${name}`,
		severity: severityOf(adv.criticality, "high"),
		fixed: strings(adv.patched_versions),
		file,
		references: url ? [url] : [],
	});
};

/** Parses `bundle-audit check --format json` output. */
export const parseBundlerAuditReport = (
	json: JsonValue | undefined,
	file: FilePath = "Gemfile.lock",
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const entry of arr(json.results)) {
		if (!isRecord(entry)) continue;
		const finding = toBundlerFinding(entry, file);
		if (finding) findings.push(finding);
	}
	return findings;
};

export const bundlerAudit = defineAuditor({
	id: ID,
	title: "bundler-audit (Ruby vulnerabilities)",
	description:
		"Runs `bundle-audit check --format json` on Ruby `Gemfile.lock` files against the Ruby Advisory Database without executing Gemfile code.",
	categories: ["supply-chain", "security"],
	targets: ["codebase"],
	engine: "external",
	tool: "bundle-audit",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const lockfiles = yield* findFiles(
				ctx,
				(p) => baseOf(p) === "Gemfile.lock",
			);
			if (!lockfiles.length) return yield* skip("No Gemfile.lock found");
			const bin = yield* requireTool(
				ctx,
				"bundle-audit",
				"Install: gem install bundler-audit (or brew install bundler-audit).",
			);
			const findings: FindingInput[] = [];
			for (const lockfile of lockfiles) {
				const dir = dirname(lockfile);
				const target = ws.absolute(dir === "." ? "." : dir);
				const res = yield* run(
					ctx,
					[bin, "check", "--format", "json", target],
					{
						cwd: target,
						// 0 = clean, 1 = vulnerabilities found.
						okCodes: [0, 1],
					},
				);
				if (!res.stdout.trim()) continue;
				findings.push(
					...parseBundlerAuditReport(
						yield* parseJson(res.stdout, "bundle-audit"),
						lockfile,
					),
				);
			}
			return findings;
		}),
});
