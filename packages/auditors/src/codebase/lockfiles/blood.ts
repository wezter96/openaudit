import type { FindingInput } from "@openaudit/core";

import { baseName, cweUrl, owaspUrl, type SourceFile, truncate } from "../util";
import { dirOf, LOCKFILES_ID } from "./shared";
import { displayUrl, isInsecureUrl } from "./sources";

export interface BloodDepEntry {
	readonly name: string;
	readonly line: number;
	readonly isGit: boolean;
	readonly url?: string | undefined;
	readonly tag?: string | undefined;
	readonly commit?: string | undefined;
	readonly allowFfi: boolean;
	readonly raw: string;
}

export interface BloodLockedDep {
	readonly name: string;
	readonly line: number;
	readonly url?: string | undefined;
	readonly ref?: string | undefined;
	readonly commit?: string | undefined;
	readonly hash?: string | undefined;
	readonly allowFfi: boolean;
	readonly raw: string;
}

export interface BloodManifest {
	readonly hasDepsBlock: boolean;
	readonly deps: ReadonlyArray<BloodDepEntry>;
}

export const isBloodManifestPath = (path: string): boolean =>
	baseName(path) === "package.blood";

export const isBloodLockfilePath = (path: string): boolean =>
	baseName(path) === "package.lock";

/** True when a `package.lock` sits in the manifest's directory or any ancestor directory. */
export const hasCoveringBloodLock = (
	manifestPath: string,
	lockPaths: ReadonlySet<string>,
): boolean => {
	let dir = dirOf(manifestPath);
	while (true) {
		if (lockPaths.has(dir ? `${dir}/package.lock` : "package.lock")) {
			return true;
		}
		if (!dir) return false;
		dir = dirOf(dir);
	}
};

/** Sibling `package.lock` path for a `package.blood` manifest. */
export const siblingBloodLockPath = (manifestPath: string): string => {
	const dir = dirOf(manifestPath);
	return dir ? `${dir}/package.lock` : "package.lock";
};

const stripLineComments = (text: string): string =>
	text
		.split(/\r\n|\r|\n/)
		.map((line) => {
			let inStr = false;
			let escaped = false;
			for (let i = 0; i < line.length; i++) {
				const ch = line[i];
				if (escaped) {
					escaped = false;
					continue;
				}
				if (ch === "\\" && inStr) {
					escaped = true;
					continue;
				}
				if (ch === '"') {
					inStr = !inStr;
					continue;
				}
				if (!inStr && ch === "/" && line[i + 1] === "/") {
					return line.slice(0, i);
				}
			}
			return line;
		})
		.join("\n");

const lineOfOffset = (text: string, offset: number): number => {
	let line = 1;
	for (let i = 0; i < offset; i++) {
		if (text.charCodeAt(i) === 10) line++;
	}
	return line;
};

interface BlockMatch {
	readonly body: string;
	readonly line: number;
}

/** Extract brace-balanced `<Keyword> { ... }` blocks from comment-stripped text. */
const extractBlocks = (text: string, keyword: string): BlockMatch[] => {
	const blocks: BlockMatch[] = [];
	const re = new RegExp(`\\b${keyword}\\s*\\{`, "g");
	for (const match of text.matchAll(re)) {
		const start = (match.index ?? 0) + match[0].length;
		let depth = 1;
		let inStr = false;
		let escaped = false;
		let end = -1;
		for (let i = start; i < text.length; i++) {
			const ch = text[i];
			if (escaped) {
				escaped = false;
				continue;
			}
			if (ch === "\\" && inStr) {
				escaped = true;
				continue;
			}
			if (ch === '"') {
				inStr = !inStr;
				continue;
			}
			if (inStr) continue;
			if (ch === "{") depth++;
			else if (ch === "}" && --depth === 0) {
				end = i;
				break;
			}
		}
		if (end >= start) {
			blocks.push({
				body: text.slice(start, end),
				line: lineOfOffset(text, match.index ?? 0),
			});
		}
	}
	return blocks;
};

const readStringField = (body: string, field: string): string | undefined => {
	const re = new RegExp(`\\b${field}\\s*:\\s*"([^"]*)"`);
	return re.exec(body)?.[1];
};

const hasBoolTrue = (body: string, field: string): boolean =>
	new RegExp(`\\b${field}\\s*:\\s*true\\b`).test(body);

/** Parse `Dep { ... }` blocks inside a Blood `package.blood` manifest. */
export const parseBloodManifest = (text: string): BloodManifest => {
	const clean = stripLineComments(text);
	const hasDepsBlock = /\bdeps\s*:\s*\[/.test(clean);
	const deps: BloodDepEntry[] = extractBlocks(clean, "Dep").map((block) => {
		const gitMatch = /\.Git\s*\{([^}]*)\}/.exec(block.body);
		const gitBody = gitMatch?.[1];
		return {
			name: readStringField(block.body, "name") ?? "(unnamed)",
			line: block.line,
			isGit: gitBody !== undefined,
			url:
				gitBody !== undefined
					? readStringField(gitBody, "url")
					: readStringField(block.body, "url"),
			tag:
				gitBody !== undefined
					? readStringField(gitBody, "tag")
					: readStringField(block.body, "tag"),
			commit:
				gitBody !== undefined
					? readStringField(gitBody, "commit")
					: readStringField(block.body, "commit"),
			allowFfi: hasBoolTrue(block.body, "allow_ffi"),
			raw: block.body.replace(/\s+/g, " ").trim(),
		};
	});
	return { hasDepsBlock, deps };
};

/** Parse `LockedDep { ... }` blocks inside a Blood `package.lock` file. */
export const parseBloodLock = (text: string): ReadonlyArray<BloodLockedDep> => {
	const clean = stripLineComments(text);
	return extractBlocks(clean, "LockedDep").map((block) => ({
		name: readStringField(block.body, "name") ?? "(unnamed)",
		line: block.line,
		url: readStringField(block.body, "url"),
		ref: readStringField(block.body, "ref"),
		commit: readStringField(block.body, "commit"),
		hash: readStringField(block.body, "hash"),
		allowFfi: hasBoolTrue(block.body, "allow_ffi"),
		raw: block.body.replace(/\s+/g, " ").trim(),
	}));
};

const VALID_INTEGRITY = /^(?:blake3|sha256|sha512):[0-9a-fA-F]{16,}$/;

const bloodFinding = (
	rule: string,
	params: {
		readonly title: string;
		readonly severity: FindingInput["severity"];
		readonly message: string;
		readonly remediation: string;
		readonly file: string;
		readonly line: number;
		readonly evidence?: string;
		readonly cwe: number;
		readonly owasp: string;
		readonly tags?: ReadonlyArray<string>;
	},
): FindingInput => ({
	ruleId: `${LOCKFILES_ID}/${rule}`,
	title: params.title,
	severity: params.severity,
	category: "supply-chain",
	message: params.message,
	location: { file: params.file, line: params.line },
	evidence: params.evidence ? truncate(params.evidence, 120) : undefined,
	remediation: params.remediation,
	references: [cweUrl(params.cwe), owaspUrl(params.owasp)],
	confidence: "high",
	tags: [
		"blood",
		`cwe-${params.cwe}`,
		`owasp-${params.owasp}`,
		...(params.tags ?? []),
	],
});

/** Audit a Blood `package.blood` manifest for supply-chain and lockfile hygiene. */
export const bloodManifestFindings = (
	file: SourceFile,
	hasSiblingLock: boolean,
): FindingInput[] => {
	const manifest = parseBloodManifest(file.text);
	const findings: FindingInput[] = [];
	if (manifest.deps.length > 0 && !hasSiblingLock) {
		findings.push(
			bloodFinding("blood-missing-lockfile", {
				title: "Blood manifest has dependencies without package.lock",
				severity: "medium",
				message: `${file.path} declares ${manifest.deps.length} dependency(ies), but no sibling package.lock pins their commits and integrity hashes.`,
				remediation:
					"Generate and commit a sibling package.lock so dependency commits and blake3 hashes are pinned and reproducible.",
				file: file.path,
				line: 1,
				evidence: `${manifest.deps.length} declared dep(s)`,
				cwe: 353,
				owasp: "a08",
			}),
		);
	}
	for (const dep of manifest.deps) {
		if (dep.url && isInsecureUrl(dep.url)) {
			findings.push(
				bloodFinding("blood-insecure-url", {
					title: `Insecure HTTP URL for Blood dependency ${dep.name}`,
					severity: "high",
					message: `Dependency "${dep.name}" uses plain HTTP (${displayUrl(dep.url)}), which exposes downloads to interception or tampering.`,
					remediation:
						"Switch the dependency URL to https:// (or a pinned SSH/verified mirror).",
					file: file.path,
					line: dep.line,
					evidence: `${dep.name}: ${displayUrl(dep.url)}`,
					cwe: 319,
					owasp: "a02",
				}),
			);
		}
		if (dep.isGit && !dep.tag && !dep.commit) {
			findings.push(
				bloodFinding("blood-unpinned-dep", {
					title: `Unpinned Git dependency ${dep.name}`,
					severity: "medium",
					message: `Git dependency "${dep.name}" in ${file.path} specifies neither a tag nor a commit SHA.`,
					remediation:
						"Pin the dependency to an immutable commit SHA or release tag and record it in package.lock.",
					file: file.path,
					line: dep.line,
					evidence: dep.raw,
					cwe: 829,
					owasp: "a08",
				}),
			);
		}
		if (dep.allowFfi) {
			findings.push(
				bloodFinding("blood-dep-allow-ffi", {
					title: `Blood dependency ${dep.name} allows FFI`,
					severity: "low",
					message: `Dependency "${dep.name}" sets \`allow_ffi: true\`, granting it permission to call native C/FFI functions outside Blood's capability checks.`,
					remediation:
						"Audit the dependency's native bindings and remove `allow_ffi: true` if FFI access is not required.",
					file: file.path,
					line: dep.line,
					evidence: `${dep.name}: allow_ffi: true`,
					cwe: 250,
					owasp: "a04",
					tags: ["ffi"],
				}),
			);
		}
	}
	return findings;
};

/** Audit a Blood `package.lock` file for unpinned commits, HTTP URLs, missing hashes, and FFI grants. */
export const bloodLockfileFindings = (file: SourceFile): FindingInput[] => {
	const locked = parseBloodLock(file.text);
	const findings: FindingInput[] = [];
	for (const dep of locked) {
		if (dep.url && isInsecureUrl(dep.url)) {
			findings.push(
				bloodFinding("blood-insecure-url", {
					title: `Insecure HTTP URL for locked Blood dependency ${dep.name}`,
					severity: "high",
					message: `Locked dependency "${dep.name}" fetches over plain HTTP (${displayUrl(dep.url)}).`,
					remediation:
						"Update the dependency URL to https:// and regenerate package.lock.",
					file: file.path,
					line: dep.line,
					evidence: `${dep.name}: ${displayUrl(dep.url)}`,
					cwe: 319,
					owasp: "a02",
				}),
			);
		}
		if (!dep.commit) {
			findings.push(
				bloodFinding("blood-unpinned-dep", {
					title: `Locked Blood dependency ${dep.name} lacks a commit SHA`,
					severity: "medium",
					message: `Locked dependency "${dep.name}" in ${file.path} has no pinned \`commit\` SHA.`,
					remediation:
						"Regenerate package.lock so every LockedDep records an immutable commit SHA.",
					file: file.path,
					line: dep.line,
					evidence: dep.raw,
					cwe: 829,
					owasp: "a08",
				}),
			);
		}
		if (!dep.hash || !VALID_INTEGRITY.test(dep.hash)) {
			findings.push(
				bloodFinding("blood-missing-integrity", {
					title: `Locked Blood dependency ${dep.name} lacks an integrity hash`,
					severity: "medium",
					message: dep.hash
						? `Locked dependency "${dep.name}" uses an unrecognized integrity hash format.`
						: `Locked dependency "${dep.name}" in ${file.path} has no blake3/sha256/sha512 integrity hash.`,
					remediation:
						"Regenerate package.lock with a blake3 (or sha256/sha512) digest for every dependency.",
					file: file.path,
					line: dep.line,
					evidence: dep.hash ? `${dep.name}: ${dep.hash}` : dep.raw,
					cwe: 353,
					owasp: "a08",
				}),
			);
		}
		if (dep.allowFfi) {
			findings.push(
				bloodFinding("blood-dep-allow-ffi", {
					title: `Locked Blood dependency ${dep.name} allows FFI`,
					severity: "low",
					message: `Locked dependency "${dep.name}" sets \`allow_ffi: true\`, permitting native C/FFI calls.`,
					remediation:
						"Review the dependency's native bindings and ensure `allow_ffi: true` is intentional and documented.",
					file: file.path,
					line: dep.line,
					evidence: `${dep.name}: allow_ffi: true`,
					cwe: 250,
					owasp: "a04",
					tags: ["ffi"],
				}),
			);
		}
	}
	return findings;
};
