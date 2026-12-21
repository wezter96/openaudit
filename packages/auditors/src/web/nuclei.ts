import { tmpdir } from "node:os";
import {
	defineAuditor,
	type FindingInput,
	requireTool,
	requireUrl,
} from "@openaudit/core";
import { Effect } from "effect";

import { isRecord, kebab, truncate } from "../codebase/util";
import { arr, jsonLines, runCommand, severityOf, str } from "../tool";

const strings = (v: unknown): string[] =>
	arr(v).filter((x): x is string => typeof x === "string");

/* -------------------------------------------------------------------------- */
/*                                   Nuclei                                   */
/* -------------------------------------------------------------------------- */

const ID = "web.nuclei";

const CWE_RE = /^cwe-(\d+)$/i;
const CVE_RE = /^cve-\d{4}-\d+$/i;

const cveTags = (classification: Record<string, unknown>): string[] =>
	strings(classification["cve-id"])
		.filter((c) => CVE_RE.test(c))
		.map((c) => c.toLowerCase());

const cweTags = (classification: Record<string, unknown>): string[] =>
	strings(classification["cwe-id"]).flatMap((c) => {
		const m = CWE_RE.exec(c);
		return m?.[1] ? [`cwe-${m[1]}`] : [];
	});

const nucleiTags = (
	templateTags: ReadonlyArray<string>,
	classification: Record<string, unknown> | undefined,
): string[] => {
	const out = new Set<string>([
		"nuclei",
		...templateTags.map((t) => t.toLowerCase()).filter(Boolean),
	]);
	if (classification) {
		for (const t of [...cveTags(classification), ...cweTags(classification)]) {
			out.add(t);
		}
	}
	return [...out];
};

const nucleiMessage = (
	desc: string | undefined,
	templateId: string,
	matched: string,
): string =>
	desc
		? `${desc} (nuclei: ${templateId})`
		: `Nuclei matched ${templateId} at ${matched}.`;

const nucleiRemediation = (info: Record<string, unknown> | undefined): string =>
	str(info?.remediation)?.trim() ??
	"Review the matched endpoint and remediate the vulnerability or misconfiguration described by the Nuclei template.";

const matchedUrl = (
	rec: Record<string, unknown>,
	fallbackUrl: string,
): string => str(rec["matched-at"]) ?? str(rec.host) ?? fallbackUrl;

const toNucleiFinding = (
	rec: Record<string, unknown>,
	fallbackUrl: string,
): FindingInput | undefined => {
	const templateId = str(rec["template-id"]);
	if (!templateId) return undefined;
	const info: Record<string, unknown> = isRecord(rec.info) ? rec.info : {};
	const matched = matchedUrl(rec, fallbackUrl);
	const classification = isRecord(info.classification)
		? info.classification
		: undefined;
	return {
		ruleId: `${ID}/${kebab(templateId)}`,
		title: truncate(str(info.name) ?? templateId, 100),
		severity: severityOf(info.severity, "medium"),
		category: "security",
		message: nucleiMessage(str(info.description)?.trim(), templateId, matched),
		location: { url: matched },
		evidence: str(rec["matcher-name"]) ?? templateId,
		remediation: nucleiRemediation(info),
		references: strings(info.reference).slice(0, 5),
		confidence: "high",
		tags: nucleiTags(strings(info.tags), classification),
	};
};

/** Parses `nuclei -jsonl` output. */
export const parseNucleiOutput = (
	stdout: string,
	fallbackUrl: string,
): FindingInput[] => {
	const findings: FindingInput[] = [];
	for (const rec of jsonLines(stdout)) {
		const finding = toNucleiFinding(rec, fallbackUrl);
		if (finding) findings.push(finding);
	}
	return findings;
};

export const nuclei = defineAuditor({
	id: ID,
	title: "Nuclei vulnerability scan",
	description:
		"Runs ProjectDiscovery `nuclei -jsonl -silent -u <url>` to test for known CVEs, misconfigurations, and exposed panels. Opt-in because it sends template probes to the target.",
	categories: ["security"],
	targets: ["url"],
	engine: "external",
	tool: "nuclei",
	network: true,
	defaultEnabled: false,
	run: (ctx) =>
		Effect.gen(function* () {
			const url = yield* requireUrl(ctx);
			const bin = yield* requireTool(
				ctx,
				"nuclei",
				"Install: brew install nuclei (or go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest).",
			);
			const res = yield* runCommand(
				ctx,
				[
					bin,
					"-u",
					url,
					"-jsonl",
					"-silent",
					"-no-color",
					"-disable-update-check",
					"-severity",
					"low,medium,high,critical",
				],
				{ cwd: tmpdir(), okCodes: [0] },
			);
			if (!res.stdout.trim()) return [];
			return parseNucleiOutput(res.stdout, url);
		}),
});
