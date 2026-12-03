import {
	defineAuditor,
	type FindingInput,
	requireTool,
	requireWorkspace,
	skip,
} from "@openaudit/core";
import { Effect } from "effect";

import { arr, parseJson, relPath, severityOf, str } from "../../tool";
import { extOf, isRecord } from "../util";
import type { FilePath, RootPath } from "./report";
import { run, vulnFinding } from "./shared";

/* -------------------------------------------------------------------------- */
/*                                dotnet-audit                                */
/* -------------------------------------------------------------------------- */

const ID = "code.dotnet-audit";

const ADVISORY_ID_RE = /\b((?:GHSA|CVE)-[0-9A-Za-z-]+)\b/i;

const advisoryIdFromUrl = (url: string | undefined): string => {
	if (!url) return "nuget-advisory";
	const m = ADVISORY_ID_RE.exec(url);
	return m?.[1] ? m[1].toUpperCase() : "nuget-advisory";
};

const packageFindings = (
	pkg: unknown,
	file: FilePath,
	framework: string | undefined,
): FindingInput[] => {
	if (!isRecord(pkg)) return [];
	const name = str(pkg.id) ?? "unknown";
	const version = str(pkg.resolvedVersion) ?? str(pkg.requestedVersion);
	return arr(pkg.vulnerabilities).flatMap((v): FindingInput[] => {
		if (!isRecord(v)) return [];
		const url = str(v.advisoryurl) ?? str(v.advisoryUrl);
		const id = advisoryIdFromUrl(url);
		const severity = severityOf(v.severity, "medium");
		return [
			vulnFinding({
				auditor: ID,
				name,
				version,
				ecosystem: "NuGet",
				id,
				aliases: [],
				summary: `Known vulnerability in ${name}${framework ? ` (${framework})` : ""}`,
				severity,
				fixed: [],
				file,
				references: url ? [url] : [],
			}),
		];
	});
};

/** Parses `dotnet list package --vulnerable --format json` output. */
export const parseDotnetAuditReport = (
	json: unknown,
	root: RootPath,
	fallbackFile: FilePath = "project.csproj",
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const proj of arr(json.projects)) {
		if (!isRecord(proj)) continue;
		const file = relPath(root, str(proj.path)) ?? fallbackFile;
		for (const fw of arr(proj.frameworks)) {
			if (!isRecord(fw)) continue;
			const framework = str(fw.framework);
			for (const pkg of arr(fw.topLevelPackages))
				findings.push(...packageFindings(pkg, file, framework));
			for (const pkg of arr(fw.transitivePackages))
				findings.push(...packageFindings(pkg, file, framework));
		}
	}
	return findings;
};

export const dotnetAudit = defineAuditor({
	id: ID,
	title: "dotnet vulnerable packages",
	description:
		"Runs `dotnet list package --vulnerable --format json` on `.sln` / `.csproj` files to find vulnerable NuGet dependencies. Opt-in because MSBuild evaluates project files when listing packages.",
	categories: ["supply-chain", "security"],
	targets: ["codebase"],
	engine: "external",
	tool: "dotnet",
	network: true,
	defaultEnabled: false,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* ws.files;
			const slns = files.filter((f) => extOf(f) === "sln");
			const csprojs = files.filter((f) => extOf(f) === "csproj");
			const targets = slns.length > 0 ? slns : csprojs;
			if (targets.length === 0)
				return yield* skip("No .csproj or .sln files in the workspace");
			const bin = yield* requireTool(
				ctx,
				"dotnet",
				"Install the .NET SDK: https://dotnet.microsoft.com/download.",
			);
			const findings: FindingInput[] = [];
			for (const target of targets) {
				const res = yield* run(
					ctx,
					[
						bin,
						"list",
						ws.absolute(target),
						"package",
						"--vulnerable",
						"--include-transitive",
						"--format",
						"json",
					],
					{
						cwd: ws.root,
						okCodes: [0],
						env: { DOTNET_CLI_TELEMETRY_OPTOUT: "1" },
					},
				);
				if (!res.stdout.trim()) continue;
				findings.push(
					...parseDotnetAuditReport(
						yield* parseJson(res.stdout, "dotnet"),
						ws.root,
						target,
					),
				);
			}
			return findings;
		}),
});
