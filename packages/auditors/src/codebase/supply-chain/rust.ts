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

import { arr, jsonLines, num, parseJson, str, withTempDir } from "../../tool";
import { osvSeverity } from "../dependencies";
import { cweUrl, isRecord, kebab, truncate } from "../util";
import {
	type AdvisoryId,
	type FilePath,
	type Json,
	type RootPath,
	strings,
} from "./report";
import {
	advisoryTags,
	baseOf,
	findFiles,
	fixedFromPatched,
	run,
	vulnFinding,
} from "./shared";

/* -------------------------------------------------------------------------- */
/*                                 cargo-audit                                */
/* -------------------------------------------------------------------------- */

const CARGO_WARNINGS: Record<
	string,
	{ rule: string; severity: Severity; label: string }
> = {
	unmaintained: {
		rule: "unmaintained-dependency",
		severity: "low",
		label: "is unmaintained",
	},
	unsound: {
		rule: "unsound-dependency",
		severity: "medium",
		label: "has a soundness issue",
	},
	yanked: {
		rule: "yanked-dependency",
		severity: "low",
		label: "was yanked from crates.io",
	},
	notice: {
		rule: "advisory-notice",
		severity: "low",
		label: "has an advisory notice",
	},
};

type CargoWarning = (typeof CARGO_WARNINGS)[string];

const recordOf = (value: JsonValue | undefined): Json =>
	isRecord(value) ? value : {};

const rustsecUrl = (id: AdvisoryId) =>
	`https://rustsec.org/advisories/${id}.html`;

const cargoSeverity = (id: AdvisoryId, cvss: string | undefined): Severity =>
	cvss
		? osvSeverity({ id, severity: [{ type: "CVSS_V3", score: cvss }] })
		: "medium";

const cargoVulnFinding = (item: Json, file: FilePath): FindingInput => {
	const advisory = recordOf(item.advisory);
	const pkg = recordOf(item.package);
	const versions = recordOf(item.versions);
	const id = str(advisory.id) ?? "unknown";
	const url = str(advisory.url);
	return vulnFinding({
		auditor: "code.cargo-audit",
		name: str(pkg.name) ?? "unknown",
		version: str(pkg.version),
		ecosystem: "crates.io",
		id,
		aliases: strings(advisory.aliases),
		summary: str(advisory.title) ?? id,
		severity: cargoSeverity(id, str(advisory.cvss)),
		fixed: strings(versions.patched).map((p) => fixedFromPatched(p) ?? p),
		file,
		references: [rustsecUrl(id), ...(url ? [url] : [])],
	});
};

const cargoWarningFinding = (
	meta: CargoWarning,
	w: Json,
	file: FilePath,
): FindingInput => {
	const pkg = recordOf(w.package);
	const advisory = recordOf(w.advisory);
	const name = str(pkg.name) ?? "unknown";
	const version = str(pkg.version);
	const id = str(advisory.id);
	const at = version ? `${name}@${version}` : name;
	return {
		ruleId: `code.cargo-audit/${meta.rule}`,
		title: `${at}: ${str(advisory.title) ?? meta.label}`,
		severity: meta.severity,
		category: "supply-chain",
		message: `${at} ${meta.label}${id ? ` (${id})` : ""}.`,
		location: { file },
		evidence: id ? `${at} ${id}` : at,
		remediation: `Replace or upgrade ${name}; see the advisory for maintained alternatives.`,
		references: id ? [rustsecUrl(id)] : [],
		confidence: "high",
		tags: [
			"owasp-a06",
			...advisoryTags([id ?? "", ...strings(advisory.aliases)]),
		],
	};
};

/** Warnings (unmaintained, unsound, yanked, ...) of one kind. */
const cargoWarningFindings = (
	[kind, list]: [string, JsonValue | undefined],
	file: FilePath,
): FindingInput[] => {
	const meta = CARGO_WARNINGS[kind] ?? CARGO_WARNINGS.notice;
	if (!meta) return [];
	return arr(list)
		.filter(isRecord)
		.map((w) => cargoWarningFinding(meta, w, file));
};

/** Parses `cargo-audit audit --json`. */
export const parseCargoAuditReport = (
	json: JsonValue | undefined,
	_root: RootPath,
	file: FilePath = "Cargo.lock",
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const vulns = recordOf(json.vulnerabilities);
	return [
		...arr(vulns.list)
			.filter(isRecord)
			.map((item) => cargoVulnFinding(item, file)),
		...Object.entries(recordOf(json.warnings)).flatMap((entry) =>
			cargoWarningFindings(entry, file),
		),
	];
};

export const cargoAudit = defineAuditor({
	id: "code.cargo-audit",
	title: "cargo-audit (Rust advisories)",
	description:
		"Checks Cargo.lock against the RustSec advisory database with cargo-audit. Reads the lockfile only, never the project's .cargo/audit.toml; nothing is compiled or fetched from the project.",
	categories: ["supply-chain", "security"],
	targets: ["codebase"],
	engine: "external",
	tool: "cargo-audit",
	network: true,
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const locks = yield* findFiles(ctx, (p) => baseOf(p) === "Cargo.lock");
			if (!locks.length) return yield* skip("No Cargo.lock found");
			const bin = yield* requireTool(
				ctx,
				"cargo-audit",
				"Install: cargo install cargo-audit --locked (or brew install cargo-audit).",
			);
			const findings: FindingInput[] = [];
			for (const lock of locks) {
				// Exit 1 = vulnerabilities found. cargo-audit reads .cargo/audit.toml
				// from its cwd, where a project could ignore advisories or point the
				// advisory database at its own URL or path, so it runs from a scratch dir.
				const res = yield* withTempDir("openaudit-cargo-audit-", (dir) =>
					run(ctx, [bin, "audit", "--json", "-f", ws.absolute(lock)], {
						cwd: dir,
						okCodes: [0, 1],
					}),
				);
				findings.push(
					...parseCargoAuditReport(
						yield* parseJson(res.stdout, "cargo-audit"),
						ws.root,
						lock,
					),
				);
			}
			return findings;
		}),
});

/* -------------------------------------------------------------------------- */
/*                                 cargo-deny                                 */
/* -------------------------------------------------------------------------- */

const DENY_ID = "code.cargo-deny";

const denyCategory = (code: string, hasAdvisory: boolean): Category => {
	if (hasAdvisory || code.startsWith("A")) return "security";
	if (code.startsWith("L")) return "compliance";
	return "supply-chain";
};

const denySeverity = (
	level: string | undefined,
	advisory: Json | undefined,
): Severity => {
	if (advisory) {
		const id = str(advisory.id) ?? "unknown";
		const cvss = str(advisory.cvss);
		if (cvss) return cargoSeverity(id, cvss);
		return "high";
	}
	return (level ?? "").toLowerCase() === "error" ? "medium" : "low";
};

interface DenyAdvisoryMeta {
	readonly title: string;
	readonly suffix: string;
	readonly evidence: string;
	readonly references: string[];
	readonly tags: string[];
}

const plainDenyMeta = (message: string, code: string): DenyAdvisoryMeta => ({
	title: message,
	suffix: "",
	evidence: code,
	references: ["https://embarkstudios.github.io/cargo-deny/"],
	tags: ["rust", "owasp-a06"],
});

const denyAdvisoryMeta = (
	advisory: Json | undefined,
	message: string,
	code: string,
): DenyAdvisoryMeta => {
	const advId = str(advisory?.id);
	if (!advisory || !advId) return plainDenyMeta(message, code);
	const advUrl = str(advisory.url);
	return {
		title: `${advId}: ${str(advisory.title) ?? message}`,
		suffix: `, ${advId}`,
		evidence: advId,
		references: [
			rustsecUrl(advId),
			...(advUrl ? [advUrl] : []),
			"https://embarkstudios.github.io/cargo-deny/",
		],
		tags: [
			"rust",
			"owasp-a06",
			...advisoryTags([advId, ...strings(advisory.aliases)]),
		],
	};
};

const toCargoDenyFinding = (
	rec: Json,
	file: FilePath,
): FindingInput | undefined => {
	if (rec.type !== "diagnostic" || !isRecord(rec.fields)) return undefined;
	const fields = rec.fields;
	const level = str(fields.severity)?.toLowerCase();
	if (level !== "error" && level !== "warning") return undefined;
	const code = str(fields.code) ?? "deny";
	const message = str(fields.message) ?? code;
	const advisory = isRecord(fields.advisory) ? fields.advisory : undefined;
	const meta = denyAdvisoryMeta(advisory, message, code);
	return {
		ruleId: `${DENY_ID}/${kebab(code)}`,
		title: truncate(meta.title, 100),
		severity: denySeverity(level, advisory),
		category: denyCategory(code, Boolean(advisory)),
		message: `${message} (cargo-deny ${code}${meta.suffix})`,
		location: { file },
		evidence: meta.evidence,
		remediation:
			"Update, replace, or configure policy for the flagged crate in `Cargo.toml` / `deny.toml`.",
		references: meta.references,
		confidence: "high",
		tags: meta.tags,
	};
};

/** Parses NDJSON lines emitted by `cargo deny check --format json`. */
export const parseCargoDenyReport = (
	stdout: string,
	file: FilePath = "Cargo.toml",
): FindingInput[] => {
	const findings: FindingInput[] = [];
	for (const rec of jsonLines(stdout)) {
		const finding = toCargoDenyFinding(rec, file);
		if (finding) findings.push(finding);
	}
	return findings;
};

export const cargoDeny = defineAuditor({
	id: DENY_ID,
	title: "cargo-deny (Rust advisories, licenses & bans)",
	description:
		"Runs `cargo deny check --format json` on Rust manifests (`Cargo.toml`) to check RustSec advisories, dependency licenses, crate bans, and sources without compiling target code.",
	categories: ["supply-chain", "security", "compliance"],
	targets: ["codebase"],
	engine: "external",
	tool: "cargo-deny",
	network: true,
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const manifests = yield* findFiles(
				ctx,
				(p) => baseOf(p) === "Cargo.toml",
			);
			if (!manifests.length) return yield* skip("No Cargo.toml found");
			const bin = yield* requireTool(
				ctx,
				"cargo-deny",
				"Install: cargo install cargo-deny --locked (or brew install cargo-deny).",
			);
			const findings: FindingInput[] = [];
			for (const manifest of manifests) {
				const res = yield* run(
					ctx,
					[
						bin,
						"check",
						"--format",
						"json",
						"--manifest-path",
						ws.absolute(manifest),
					],
					// 0 = clean, 1 = denied advisories/licenses/bans.
					{ cwd: ws.root, okCodes: [0, 1] },
				);
				findings.push(...parseCargoDenyReport(res.stdout, manifest));
			}
			return findings;
		}),
});

/* -------------------------------------------------------------------------- */
/*                                cargo-geiger                                */
/* -------------------------------------------------------------------------- */

const GEIGER_ID = "code.cargo-geiger";

const unsafeCount = (used: Json): number => {
	let total = 0;
	for (const key of [
		"functions",
		"exprs",
		"item_impls",
		"item_traits",
		"methods",
	]) {
		const bucket = recordOf(used[key]);
		total += num(bucket.unsafe_) ?? 0;
	}
	return total;
};

/** Parses `cargo geiger --output-format Json` output. */
export const parseCargoGeigerReport = (
	json: JsonValue | undefined,
	file: FilePath = "Cargo.toml",
): FindingInput[] => {
	if (!isRecord(json)) return [];
	const findings: FindingInput[] = [];
	for (const item of arr(json.packages)) {
		if (!isRecord(item)) continue;
		const pkg = recordOf(item.package);
		const id = recordOf(pkg.id);
		const name = str(id.name);
		if (!name) continue;
		const version = str(id.version);
		const unsafety = recordOf(item.unsafety);
		const used = recordOf(unsafety.used);
		const count = unsafeCount(used);
		if (count <= 0) continue;
		const at = version ? `${name}@${version}` : name;
		findings.push({
			ruleId: `${GEIGER_ID}/unsafe-usage`,
			title: `${at} uses ${count} unsafe Rust construct${count === 1 ? "" : "s"}`,
			severity: count >= 10 ? "medium" : "low",
			category: "security",
			message: `Crate ${at} contains ${count} used \`unsafe\` Rust construct${count === 1 ? "" : "s"} (functions, expressions, impls, traits, or methods).`,
			location: { file },
			evidence: `${at} (unsafe=${count})`,
			remediation:
				"Audit `unsafe` blocks for memory-safety invariants, add `// SAFETY:` comments, or prefer safe abstractions / `#![forbid(unsafe_code)]` where possible.",
			references: ["https://github.com/geiger-rs/cargo-geiger", cweUrl(119)],
			confidence: "high",
			tags: ["rust", "unsafe", "cwe-119"],
		});
	}
	return findings;
};

export const cargoGeiger = defineAuditor({
	id: GEIGER_ID,
	title: "cargo-geiger (Rust unsafe usage)",
	description:
		"Runs `cargo geiger --output-format Json` on Rust manifests (`Cargo.toml`) to quantify `unsafe` Rust usage across a crate and its dependency graph. Opt-in because cargo metadata resolution may inspect local/cached crates.",
	categories: ["security", "supply-chain"],
	targets: ["codebase"],
	engine: "external",
	tool: "cargo-geiger",
	defaultEnabled: false,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const manifests = yield* findFiles(
				ctx,
				(p) => baseOf(p) === "Cargo.toml",
			);
			if (!manifests.length) return yield* skip("No Cargo.toml found");
			const bin = yield* requireTool(
				ctx,
				"cargo-geiger",
				"Install: cargo install cargo-geiger --locked.",
			);
			const findings: FindingInput[] = [];
			for (const manifest of manifests) {
				const res = yield* run(
					ctx,
					[
						bin,
						"--output-format",
						"Json",
						"--manifest-path",
						ws.absolute(manifest),
					],
					{
						cwd: ws.root,
						okCodes: [0, 1],
						env: { CARGO_NET_OFFLINE: "true" },
					},
				);
				if (!res.stdout.trim()) continue;
				findings.push(
					...parseCargoGeigerReport(
						yield* parseJson(res.stdout, "cargo-geiger"),
						manifest,
					),
				);
			}
			return findings;
		}),
});
