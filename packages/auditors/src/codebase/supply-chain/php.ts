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
import type { FilePath } from "./report";
import { baseOf, findFiles, run, vulnFinding } from "./shared";

/* -------------------------------------------------------------------------- */
/*                               composer-audit                               */
/* -------------------------------------------------------------------------- */

const ID = "code.composer-audit";

const toComposerFinding = (
	pkgName: string,
	adv: JsonObject,
	file: FilePath,
): FindingInput => {
	const id = str(adv.cve) ?? str(adv.advisoryId) ?? "composer-advisory";
	const advisoryId = str(adv.advisoryId);
	const aliases = advisoryId && advisoryId !== id ? [advisoryId] : [];
	const link = str(adv.link);
	return vulnFinding({
		auditor: ID,
		name: str(adv.packageName) ?? pkgName,
		version: str(adv.affectedVersions),
		ecosystem: "Packagist",
		id,
		aliases,
		summary: str(adv.title) ?? `Known vulnerability in ${pkgName}`,
		severity: severityOf(adv.severity, "high"),
		fixed: [],
		file,
		references: link ? [link] : [],
	});
};

/** Parses `composer audit --format=json` output. */
export const parseComposerAuditReport = (
	json: JsonValue | undefined,
	file: FilePath = "composer.lock",
): FindingInput[] => {
	if (!isRecord(json) || !isRecord(json.advisories)) return [];
	const findings: FindingInput[] = [];
	for (const [pkg, list] of Object.entries(json.advisories)) {
		for (const item of arr(list)) {
			if (isRecord(item)) findings.push(toComposerFinding(pkg, item, file));
		}
	}
	return findings;
};

export const composerAudit = defineAuditor({
	id: ID,
	title: "composer audit (PHP vulnerabilities)",
	description:
		"Runs `composer audit --format=json --locked --no-plugins --no-scripts` on PHP `composer.lock` files without executing Composer plugins or scripts.",
	categories: ["supply-chain", "security"],
	targets: ["codebase"],
	engine: "external",
	tool: "composer",
	network: true,
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const lockfiles = yield* findFiles(
				ctx,
				(p) => baseOf(p) === "composer.lock",
			);
			if (!lockfiles.length) return yield* skip("No composer.lock found");
			const bin = yield* requireTool(
				ctx,
				"composer",
				"Install Composer: https://getcomposer.org/download/ (or brew install composer).",
			);
			const findings: FindingInput[] = [];
			for (const lockfile of lockfiles) {
				const dir = dirname(lockfile);
				const cwd = ws.absolute(dir === "." ? "." : dir);
				const res = yield* run(
					ctx,
					[
						bin,
						"audit",
						"--format=json",
						"--locked",
						"--no-interaction",
						"--no-plugins",
						"--no-scripts",
					],
					{
						cwd,
						// 0 = clean, 1 = advisories found, 2 = abandoned only, 3 = both.
						okCodes: [0, 1, 2, 3],
					},
				);
				if (!res.stdout.trim()) continue;
				findings.push(
					...parseComposerAuditReport(
						yield* parseJson(res.stdout, "composer"),
						lockfile,
					),
				);
			}
			return findings;
		}),
});
