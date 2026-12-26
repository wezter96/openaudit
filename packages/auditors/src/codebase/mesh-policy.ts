import {
	defineAuditor,
	type FindingInput,
	requireWorkspace,
	skip,
} from "@openaudit/core";
import { Effect } from "effect";

import {
	cweUrl,
	isFixturePath,
	isRecord,
	lineLocator,
	owaspLlmUrl,
	owaspUrl,
	parseJsonc,
	readTextFiles,
	type SourceFile,
	scrubLine,
	truncate,
} from "./util";

/* -------------------------------------------------------------------------- */
/*                              agent.mesh-policy                             */
/* -------------------------------------------------------------------------- */

const ID = "agent.mesh-policy";

/** Maximum directory depth (relative to workspace root) scanned for policy files. */
const MAX_POLICY_DEPTH = 3;

/** Maximum recommended capability lease TTL (24 hours). */
const MAX_ALLOWED_TTL_SECS = 86_400;

/** AgentMesh policy and audit snapshot files checked by this auditor. */
export const MESH_POLICY_FILE_RE =
	/(?:^|\/)(?:mesh-policy\.json|agentmesh\.json|agentmesh-audit\.json|[^/]+\.mesh-policy\.json)$/i;

const SKIP_DIR_RE = /(?:^|\/)(?:node_modules|target|\.git)\//;

const WILDCARD_HOST_RE = /^(?:\*(?:\.\*)*|0\.0\.0\.0\/0|::\/0)$/;

const LOOPBACK_HOST_RE =
	/^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1|0\.0\.0\.0)$/i;

const HIGH_PRIV_CAP_RE =
	/(?:^|:)(?:prod|ssh)(?::|$)|(?::|^)(?:write|admin)(?:$|:)/i;

const HTTP_URL_HOST_RE = /^http:\/\/([^/:?#]+)/i;

const CONTAINER_KEYS = [
	"policy",
	"mesh",
	"network",
	"egress",
	"firewall",
	"security",
	"crypto",
	"transport",
	"coordinator",
	"trust",
	"leases",
	"lease",
	"auth",
];

const NESTED_CONTAINER_KEYS = [
	"egress",
	"firewall",
	"security",
	"crypto",
	"coordinator",
	"leases",
	"lease",
];

const LIST_ITEM_KEYS = ["policy", "egress", "coordinator", "crypto", "leases"];

const CAPABILITY_FIELDS = [
	"capabilities",
	"grants",
	"capability_grants",
	"capabilityGrants",
];

const CAPABILITY_NAME_KEYS = ["name", "capability", "scope", "pattern", "id"];

const SINGLE_HOST_FIELDS = [
	"host",
	"domain",
	"destination",
	"target",
	"to",
	"url",
	"cidr",
];

const MULTI_HOST_FIELDS = ["hosts", "domains", "destinations", "targets"];

const TTL_FIELDS = [
	"max_ttl_secs",
	"maxTtlSecs",
	"lease_ttl_secs",
	"leaseTtlSecs",
	"default_ttl_secs",
	"defaultTtlSecs",
] as const;

const PQ_FIELDS = [
	"post_quantum",
	"postQuantum",
	"pq_enabled",
	"pqEnabled",
] as const;

const VERIFY_SIG_FIELDS = [
	"verify_org_signatures",
	"verifyOrgSignatures",
] as const;

interface PolicyCtx {
	readonly file: SourceFile;
	readonly lineOf: (index: number) => number;
	readonly pushUnique: (key: string, f: FindingInput) => void;
}

interface CapabilityEntry {
	readonly name: string;
	readonly requireMobileApproval: boolean;
	readonly maxTtlSecs?: number | undefined;
}

const pathDepth = (path: string): number => {
	let depth = 0;
	for (let i = 0; i < path.length; i++) {
		if (path.charCodeAt(i) === 47) depth++;
	}
	return depth;
};

/** Returns true when `path` is an AgentMesh policy or audit snapshot eligible for scanning. */
export const isMeshPolicyPath = (path: string): boolean =>
	!isFixturePath(path) &&
	!SKIP_DIR_RE.test(path) &&
	pathDepth(path) <= MAX_POLICY_DEPTH &&
	MESH_POLICY_FILE_RE.test(path);

const lineForNeedle = (ctx: PolicyCtx, needle: string): number => {
	const idx = ctx.file.text.indexOf(needle);
	return idx === -1 ? 1 : ctx.lineOf(idx);
};

const DENY_ACTIONS = new Set(["deny", "block"]);
const ALLOW_ACTIONS = new Set(["allow", "permit"]);

const isDenyAction = (value: unknown): boolean =>
	typeof value === "string" && DENY_ACTIONS.has(value.toLowerCase());

const isAllowAction = (value: unknown): boolean =>
	typeof value === "string" && ALLOW_ACTIONS.has(value.toLowerCase());

const extractHostFromValue = (raw: string): string => {
	const trimmed = raw.trim();
	const urlMatch = HTTP_URL_HOST_RE.exec(trimmed);
	if (urlMatch?.[1]) return urlMatch[1];
	const stripped = trimmed.replace(/^https?:\/\//i, "").split(/[/?#]/)[0] ?? "";
	if (stripped.startsWith("[")) {
		const end = stripped.indexOf("]");
		return end === -1 ? stripped : stripped.slice(0, end + 1);
	}
	const colon = stripped.indexOf(":");
	return colon === -1 ? stripped : stripped.slice(0, colon);
};

const addChildren = (
	add: (obj: unknown) => void,
	obj: unknown,
	keys: ReadonlyArray<string>,
): void => {
	if (!isRecord(obj)) return;
	for (const key of keys) add(obj[key]);
};

const collectCandidateContainers = (
	root: Record<string, unknown>,
): ReadonlyArray<Record<string, unknown>> => {
	const containers: Record<string, unknown>[] = [];
	const seen = new Set<Record<string, unknown>>();
	const add = (obj: unknown) => {
		if (!isRecord(obj) || seen.has(obj)) return;
		seen.add(obj);
		containers.push(obj);
	};

	add(root);
	for (const key of CONTAINER_KEYS) {
		const child = root[key];
		add(child);
		addChildren(add, child, NESTED_CONTAINER_KEYS);
	}
	for (const listKey of ["policies", "networks", "snapshots"]) {
		const list = root[listKey];
		if (!Array.isArray(list)) continue;
		for (const item of list) {
			add(item);
			addChildren(add, item, LIST_ITEM_KEYS);
		}
	}
	return containers;
};

const collectEgressRules = (
	containers: ReadonlyArray<Record<string, unknown>>,
): ReadonlyArray<unknown> => {
	const rules: unknown[] = [];
	const seen = new Set<unknown>();
	const addList = (val: unknown) => {
		if (!Array.isArray(val)) return;
		for (const item of val) {
			if (seen.has(item)) continue;
			seen.add(item);
			rules.push(item);
		}
	};

	for (const container of containers) {
		addList(container.egress);
		addList(container.egress_rules);
		addList(container.egressRules);
		addList(container.rules);
	}
	return rules;
};

const readNumericTtl = (obj: Record<string, unknown>): number | undefined => {
	for (const key of [...TTL_FIELDS, "ttl_secs", "ttlSecs"]) {
		const val = obj[key];
		if (typeof val === "number" && Number.isFinite(val)) return val;
	}
	return undefined;
};

const capabilityNameOf = (item: Record<string, unknown>): string => {
	for (const key of CAPABILITY_NAME_KEYS) {
		const val = item[key];
		if (typeof val === "string" && val) return val;
	}
	return "";
};

const requiresMobileApproval = (obj: Record<string, unknown>): boolean =>
	obj.require_mobile_approval === true || obj.requireMobileApproval === true;

const collectArrayCapabilities = (
	raw: ReadonlyArray<unknown>,
	pushEntry: (entry: CapabilityEntry) => void,
): void => {
	for (const item of raw) {
		if (typeof item === "string") {
			pushEntry({ name: item, requireMobileApproval: false });
			continue;
		}
		if (!isRecord(item)) continue;
		const name = capabilityNameOf(item);
		if (!name) continue;
		pushEntry({
			name,
			requireMobileApproval: requiresMobileApproval(item),
			maxTtlSecs: readNumericTtl(item),
		});
	}
};

const collectRecordCapabilities = (
	raw: Record<string, unknown>,
	pushEntry: (entry: CapabilityEntry) => void,
): void => {
	for (const [name, cfg] of Object.entries(raw)) {
		if (isRecord(cfg)) {
			pushEntry({
				name,
				requireMobileApproval: requiresMobileApproval(cfg),
				maxTtlSecs: readNumericTtl(cfg),
			});
		} else if (cfg === true) {
			pushEntry({ name, requireMobileApproval: false });
		}
	}
};

const collectCapabilities = (
	containers: ReadonlyArray<Record<string, unknown>>,
): ReadonlyArray<CapabilityEntry> => {
	const entries: CapabilityEntry[] = [];
	const seen = new Set<string>();
	const pushEntry = (entry: CapabilityEntry) => {
		const key = `${entry.name}:${entry.requireMobileApproval}:${entry.maxTtlSecs ?? ""}`;
		if (seen.has(key)) return;
		seen.add(key);
		entries.push(entry);
	};

	for (const container of containers) {
		for (const field of CAPABILITY_FIELDS) {
			const raw = container[field];
			if (Array.isArray(raw)) collectArrayCapabilities(raw, pushEntry);
			else if (isRecord(raw)) collectRecordCapabilities(raw, pushEntry);
		}
	}
	return entries;
};

const pushTrimmed = (out: string[], val: unknown): void => {
	if (typeof val === "string" && val.trim()) out.push(val.trim());
};

const ruleHosts = (rule: Record<string, unknown>): string[] => {
	const hosts: string[] = [];
	for (const field of SINGLE_HOST_FIELDS) pushTrimmed(hosts, rule[field]);
	for (const field of MULTI_HOST_FIELDS) {
		const val = rule[field];
		if (!Array.isArray(val)) continue;
		for (const item of val) pushTrimmed(hosts, item);
	}
	return hosts;
};

const ruleHasPort80 = (rule: Record<string, unknown>): boolean => {
	if (rule.port === 80 || rule.port === "80") return true;
	if (!Array.isArray(rule.ports)) return false;
	return rule.ports.some((p) => p === 80 || p === "80");
};

const ruleProto = (rule: Record<string, unknown>): string => {
	if (typeof rule.protocol === "string") return rule.protocol.toLowerCase();
	if (typeof rule.proto === "string") return rule.proto.toLowerCase();
	return "";
};

const ruleHasTls = (rule: Record<string, unknown>): boolean =>
	rule.tls === true || rule.require_tls === true || rule.requireTls === true;

const checkDefaultActions = (
	ctx: PolicyCtx,
	containers: ReadonlyArray<Record<string, unknown>>,
): void => {
	for (const container of containers) {
		for (const field of ["default_action", "defaultAction"] as const) {
			const val = container[field];
			if (!isAllowAction(val)) continue;
			const line = lineForNeedle(ctx, `"${field}"`);
			ctx.pushUnique(`default-action:${field}:${line}`, {
				ruleId: `${ID}/default-action-allow`,
				title: `AgentMesh policy sets \`${field}\` to \`"${String(val)}"\``,
				severity: "critical",
				category: "security",
				message: `AgentMesh policy in ${ctx.file.path} sets \`${field}\` to \`"${String(val)}"\` instead of \`"deny"\`, defeating the default-deny egress firewall and permitting arbitrary outbound agent traffic.`,
				location: { file: ctx.file.path, line },
				evidence: truncate(scrubLine(`"${field}": "${String(val)}"`)),
				remediation:
					'Set `default_action` to `"deny"` and allowlist only required destinations explicitly. Apply and verify with `agentmesh policy set-default deny && agentmesh policy verify`.',
				references: [cweUrl(276), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-276", "owasp-llm06", "agentmesh"],
			});
		}
	}
};

const pushWildcardFinding = (
	ctx: PolicyCtx,
	rawHost: string,
	evidence: string,
	line: number,
): void => {
	ctx.pushUnique(`wildcard:${rawHost}:${line}`, {
		ruleId: `${ID}/wildcard-egress`,
		title: `Wildcard egress rule \`${rawHost}\` in AgentMesh policy`,
		severity: "high",
		category: "security",
		message: `Egress rule allowing \`${rawHost}\` in ${ctx.file.path} permits unrestricted outbound connections, enabling data exfiltration by compromised agents.`,
		location: { file: ctx.file.path, line },
		evidence: truncate(scrubLine(evidence)),
		remediation:
			"Replace wildcard egress hosts (`*` / `*.*`) with explicit destination hostnames or CIDRs. Update the policy with `agentmesh egress remove '*' && agentmesh policy verify`.",
		references: [cweUrl(284), owaspLlmUrl("llm06")],
		confidence: "high",
		tags: ["cwe-284", "owasp-llm06", "agentmesh"],
	});
};

interface CleartextFindingInput {
	readonly key: string;
	readonly host: string;
	readonly evidence: string;
	readonly line: number;
}

const pushCleartextFinding = (
	ctx: PolicyCtx,
	input: CleartextFindingInput,
): void => {
	ctx.pushUnique(input.key, {
		ruleId: `${ID}/cleartext-http-egress`,
		title: `Cleartext HTTP egress rule to \`${input.host}\``,
		severity: "medium",
		category: "security",
		message: `Egress rule for \`${input.host}\` in ${ctx.file.path} allows unencrypted HTTP traffic (port 80 without TLS) to a non-localhost destination, exposing agent payloads and tokens in transit.`,
		location: { file: ctx.file.path, line: input.line },
		evidence: truncate(scrubLine(input.evidence)),
		remediation:
			"Use HTTPS (port 443 with TLS) instead of cleartext HTTP (port 80) for non-localhost egress destinations. Update with `agentmesh egress update <host> --port 443 --tls && agentmesh policy verify`.",
		references: [cweUrl(319), owaspUrl("a02")],
		confidence: "high",
		tags: ["cwe-319", "owasp-a02", "agentmesh"],
	});
};

const checkStringEgressRule = (ctx: PolicyCtx, rawRule: string): void => {
	const trimmed = rawRule.trim();
	const host = extractHostFromValue(trimmed);
	const line = lineForNeedle(ctx, trimmed);
	if (WILDCARD_HOST_RE.test(trimmed) || WILDCARD_HOST_RE.test(host)) {
		pushWildcardFinding(ctx, trimmed, trimmed, line);
	}
	if (HTTP_URL_HOST_RE.test(trimmed) && !LOOPBACK_HOST_RE.test(host)) {
		pushCleartextFinding(ctx, {
			key: `cleartext:${trimmed}:${line}`,
			host,
			evidence: trimmed,
			line,
		});
	}
};

interface EgressHostCheck {
	readonly rawHost: string;
	readonly isCleartextPortOrProto: boolean;
	readonly hasPort80: boolean;
}

const checkRecordHost = (ctx: PolicyCtx, check: EgressHostCheck): void => {
	const host = extractHostFromValue(check.rawHost);
	const line = lineForNeedle(ctx, check.rawHost);
	if (WILDCARD_HOST_RE.test(check.rawHost) || WILDCARD_HOST_RE.test(host)) {
		pushWildcardFinding(ctx, check.rawHost, `host: "${check.rawHost}"`, line);
	}
	if (!host || LOOPBACK_HOST_RE.test(host)) return;
	if (check.isCleartextPortOrProto || HTTP_URL_HOST_RE.test(check.rawHost)) {
		const evidence = `host: "${check.rawHost}"${check.hasPort80 ? ", port: 80" : ""}`;
		pushCleartextFinding(ctx, {
			key: `cleartext:${host}:${line}`,
			host,
			evidence,
			line,
		});
	}
};

const checkRecordEgressRule = (
	ctx: PolicyCtx,
	rawRule: Record<string, unknown>,
): void => {
	if (isDenyAction(rawRule.action) || isDenyAction(rawRule.effect)) return;
	const hasPort80 = ruleHasPort80(rawRule);
	const isCleartextPortOrProto =
		!ruleHasTls(rawRule) && (hasPort80 || ruleProto(rawRule) === "http");
	for (const rawHost of ruleHosts(rawRule)) {
		checkRecordHost(ctx, { rawHost, isCleartextPortOrProto, hasPort80 });
	}
};

const checkEgressRules = (
	ctx: PolicyCtx,
	containers: ReadonlyArray<Record<string, unknown>>,
): void => {
	for (const rawRule of collectEgressRules(containers)) {
		if (typeof rawRule === "string") checkStringEgressRule(ctx, rawRule);
		else if (isRecord(rawRule)) checkRecordEgressRule(ctx, rawRule);
	}
};

const isFiniteNumber = (val: unknown): val is number =>
	typeof val === "number" && Number.isFinite(val);

const checkContainerTtls = (
	ctx: PolicyCtx,
	containers: ReadonlyArray<Record<string, unknown>>,
): void => {
	for (const container of containers) {
		for (const field of TTL_FIELDS) {
			const val = container[field];
			if (!isFiniteNumber(val) || val <= MAX_ALLOWED_TTL_SECS) continue;
			const line = lineForNeedle(ctx, `"${field}"`);
			ctx.pushUnique(`ttl:${field}:${val}:${line}`, {
				ruleId: `${ID}/excessive-lease-ttl`,
				title: `Excessive capability lease TTL (\`${field}: ${val}\`)`,
				severity: "medium",
				category: "security",
				message: `AgentMesh policy in ${ctx.file.path} sets \`${field}\` to ${val} seconds (> 24 hours). Long-lived capability leases widen the blast radius if an agent session is compromised.`,
				location: { file: ctx.file.path, line },
				evidence: truncate(scrubLine(`"${field}": ${val}`)),
				remediation:
					"Shorten capability lease TTLs to 3600 seconds (1 hour) or less (and never above 86400s). Update with `agentmesh lease set-max-ttl 3600 && agentmesh policy verify`.",
				references: [cweUrl(613), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-613", "owasp-llm06", "agentmesh"],
			});
		}
	}
};

const checkCapabilities = (
	ctx: PolicyCtx,
	containers: ReadonlyArray<Record<string, unknown>>,
): void => {
	for (const cap of collectCapabilities(containers)) {
		const line = lineForNeedle(ctx, cap.name);
		if (cap.maxTtlSecs !== undefined && cap.maxTtlSecs > MAX_ALLOWED_TTL_SECS) {
			ctx.pushUnique(`cap-ttl:${cap.name}:${cap.maxTtlSecs}`, {
				ruleId: `${ID}/excessive-lease-ttl`,
				title: `Excessive lease TTL (${cap.maxTtlSecs}s) for capability \`${cap.name}\``,
				severity: "medium",
				category: "security",
				message: `Capability \`${cap.name}\` in ${ctx.file.path} allows lease TTLs up to ${cap.maxTtlSecs} seconds (> 24 hours). Short-lived leases limit exposure if an agent is compromised.`,
				location: { file: ctx.file.path, line },
				evidence: truncate(
					scrubLine(`${cap.name} (max_ttl_secs: ${cap.maxTtlSecs})`),
				),
				remediation:
					"Shorten capability lease TTLs to 3600 seconds (1 hour) or less. Update with `agentmesh lease set-max-ttl 3600 && agentmesh policy verify`.",
				references: [cweUrl(613), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-613", "owasp-llm06", "agentmesh"],
			});
		}
		if (HIGH_PRIV_CAP_RE.test(cap.name) && !cap.requireMobileApproval) {
			ctx.pushUnique(`high-priv:${cap.name}`, {
				ruleId: `${ID}/high-priv-no-approval`,
				title: `High-privilege capability \`${cap.name}\` lacks mobile approval`,
				severity: "medium",
				category: "security",
				message: `High-privilege capability \`${cap.name}\` in ${ctx.file.path} does not set \`require_mobile_approval: true\`, allowing unattended agents to exercise sensitive production, write, admin, or SSH access.`,
				location: { file: ctx.file.path, line },
				evidence: truncate(
					scrubLine(`${cap.name}: require_mobile_approval != true`),
				),
				remediation:
					"Require interactive mobile approval (`require_mobile_approval: true`) for high-privilege capabilities (`prod:*`, `*:write`, `*:admin`, `ssh:*`). Run `agentmesh capability require-approval <capability> --mobile && agentmesh policy verify`.",
				references: [cweUrl(862), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-862", "owasp-llm06", "agentmesh"],
			});
		}
	}
};

interface DisabledFlagRule {
	readonly fields: ReadonlyArray<string>;
	readonly keyPrefix: string;
	readonly ruleId: string;
	readonly titleFor: (field: string) => string;
	readonly messageFor: (path: string, field: string) => string;
	readonly remediation: string;
	readonly cwe: number;
	readonly owasp: string;
}

const PQ_RULE: DisabledFlagRule = {
	fields: PQ_FIELDS,
	keyPrefix: "pq",
	ruleId: `${ID}/post-quantum-disabled`,
	titleFor: (field) =>
		`Post-quantum cryptography disabled (\`${field}: false\`)`,
	messageFor: (path, field) =>
		`AgentMesh policy in ${path} explicitly disables post-quantum key exchange (\`${field}: false\`), weakening mesh tunnel confidentiality against harvest-now-decrypt-later threats.`,
	remediation:
		"Re-enable post-quantum hybrid key exchange (`post_quantum: true` / `pq_enabled: true`). Run `agentmesh crypto enable-pq && agentmesh policy verify`.",
	cwe: 327,
	owasp: "a02",
};

const COORDINATOR_RULE: DisabledFlagRule = {
	fields: VERIFY_SIG_FIELDS,
	keyPrefix: "coordinator",
	ruleId: `${ID}/unverified-coordinator`,
	titleFor: (field) => `Unverified coordinator mode (\`${field}: false\`)`,
	messageFor: (path, field) =>
		`AgentMesh policy in ${path} disables coordinator organization signature verification (\`${field}: false\`), allowing tampered mesh topologies or policies to be accepted without cryptographic proof.`,
	remediation:
		"Enable coordinator organization signature verification (`verify_org_signatures: true`). Run `agentmesh coordinator verify-signatures --enable && agentmesh policy verify`.",
	cwe: 345,
	owasp: "a08",
};

const checkDisabledFlag = (
	ctx: PolicyCtx,
	containers: ReadonlyArray<Record<string, unknown>>,
	rule: DisabledFlagRule,
): void => {
	for (const container of containers) {
		for (const field of rule.fields) {
			if (container[field] !== false) continue;
			const line = lineForNeedle(ctx, `"${field}"`);
			ctx.pushUnique(`${rule.keyPrefix}:${field}:${line}`, {
				ruleId: rule.ruleId,
				title: rule.titleFor(field),
				severity: "high",
				category: "security",
				message: rule.messageFor(ctx.file.path, field),
				location: { file: ctx.file.path, line },
				evidence: truncate(scrubLine(`"${field}": false`)),
				remediation: rule.remediation,
				references: [cweUrl(rule.cwe), owaspUrl(rule.owasp)],
				confidence: "high",
				tags: [`cwe-${rule.cwe}`, `owasp-${rule.owasp}`, "agentmesh"],
			});
		}
	}
};

/** Scans one AgentMesh policy or audit snapshot file for security misconfigurations. */
export const scanMeshPolicy = (file: SourceFile): FindingInput[] => {
	const parsed = parseJsonc(file.text);
	if (!isRecord(parsed)) return [];
	const containers = collectCandidateContainers(parsed);
	const findings: FindingInput[] = [];
	const seen = new Set<string>();
	const ctx: PolicyCtx = {
		file,
		lineOf: lineLocator(file.text),
		pushUnique: (key, f) => {
			if (seen.has(key)) return;
			seen.add(key);
			findings.push(f);
		},
	};
	checkDefaultActions(ctx, containers);
	checkEgressRules(ctx, containers);
	checkContainerTtls(ctx, containers);
	checkCapabilities(ctx, containers);
	checkDisabledFlag(ctx, containers, PQ_RULE);
	checkDisabledFlag(ctx, containers, COORDINATOR_RULE);
	return findings;
};

export const meshPolicy = defineAuditor({
	id: ID,
	title: "AgentMesh policy security",
	description:
		"Scans AgentMesh policy and audit snapshot files (`mesh-policy.json`, `agentmesh.json`, `agentmesh-audit.json`, `*.mesh-policy.json`) for default-allow egress, wildcard egress hosts, excessive capability lease TTLs, high-privilege capabilities without mobile approval, cleartext HTTP egress, disabled post-quantum crypto, and unverified coordinator mode.",
	categories: ["security"],
	targets: ["codebase"],
	engine: "builtin",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* readTextFiles(ws, isMeshPolicyPath);
			if (files.length === 0)
				return yield* skip("No AgentMesh policy files found");
			return files.flatMap(scanMeshPolicy);
		}),
});
