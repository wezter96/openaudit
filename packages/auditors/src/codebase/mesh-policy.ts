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

const lineForNeedle = (
	text: string,
	lineOf: (index: number) => number,
	needle: string,
): number => {
	const idx = text.indexOf(needle);
	return idx === -1 ? 1 : lineOf(idx);
};

const isDenyAction = (value: unknown): boolean =>
	typeof value === "string" &&
	(value.toLowerCase() === "deny" || value.toLowerCase() === "block");

const isAllowAction = (value: unknown): boolean =>
	typeof value === "string" &&
	(value.toLowerCase() === "allow" || value.toLowerCase() === "permit");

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
	for (const key of [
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
	]) {
		const child = root[key];
		add(child);
		if (isRecord(child)) {
			for (const nested of [
				"egress",
				"firewall",
				"security",
				"crypto",
				"coordinator",
				"leases",
				"lease",
			]) {
				add(child[nested]);
			}
		}
	}

	for (const listKey of ["policies", "networks", "snapshots"]) {
		const list = root[listKey];
		if (!Array.isArray(list)) continue;
		for (const item of list) {
			add(item);
			if (isRecord(item)) {
				add(item.policy);
				add(item.egress);
				add(item.coordinator);
				add(item.crypto);
				add(item.leases);
			}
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

interface CapabilityEntry {
	readonly name: string;
	readonly requireMobileApproval: boolean;
	readonly maxTtlSecs?: number;
}

const readNumericTtl = (obj: Record<string, unknown>): number | undefined => {
	for (const key of [
		"max_ttl_secs",
		"maxTtlSecs",
		"lease_ttl_secs",
		"leaseTtlSecs",
		"ttl_secs",
		"ttlSecs",
		"default_ttl_secs",
		"defaultTtlSecs",
	]) {
		const val = obj[key];
		if (typeof val === "number" && Number.isFinite(val)) return val;
	}
	return undefined;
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
		for (const field of [
			"capabilities",
			"grants",
			"capability_grants",
			"capabilityGrants",
		]) {
			const raw = container[field];
			if (Array.isArray(raw)) {
				for (const item of raw) {
					if (typeof item === "string") {
						pushEntry({ name: item, requireMobileApproval: false });
					} else if (isRecord(item)) {
						const name =
							(typeof item.name === "string" && item.name) ||
							(typeof item.capability === "string" && item.capability) ||
							(typeof item.scope === "string" && item.scope) ||
							(typeof item.pattern === "string" && item.pattern) ||
							(typeof item.id === "string" && item.id) ||
							"";
						if (!name) continue;
						const requireMobileApproval =
							item.require_mobile_approval === true ||
							item.requireMobileApproval === true;
						pushEntry({
							name,
							requireMobileApproval,
							maxTtlSecs: readNumericTtl(item),
						});
					}
				}
			} else if (isRecord(raw)) {
				for (const [name, cfg] of Object.entries(raw)) {
					if (isRecord(cfg)) {
						const requireMobileApproval =
							cfg.require_mobile_approval === true ||
							cfg.requireMobileApproval === true;
						pushEntry({
							name,
							requireMobileApproval,
							maxTtlSecs: readNumericTtl(cfg),
						});
					} else if (cfg === true) {
						pushEntry({ name, requireMobileApproval: false });
					}
				}
			}
		}
	}
	return entries;
};

const ruleHosts = (rule: Record<string, unknown>): string[] => {
	const hosts: string[] = [];
	for (const field of [
		"host",
		"domain",
		"destination",
		"target",
		"to",
		"url",
		"cidr",
	]) {
		const val = rule[field];
		if (typeof val === "string" && val.trim()) hosts.push(val.trim());
	}
	for (const field of ["hosts", "domains", "destinations", "targets"]) {
		const val = rule[field];
		if (!Array.isArray(val)) continue;
		for (const item of val) {
			if (typeof item === "string" && item.trim()) hosts.push(item.trim());
		}
	}
	return hosts;
};

const ruleHasPort80 = (rule: Record<string, unknown>): boolean => {
	if (rule.port === 80 || rule.port === "80") return true;
	if (Array.isArray(rule.ports)) {
		for (const p of rule.ports) {
			if (p === 80 || p === "80") return true;
		}
	}
	return false;
};

/** Scans one AgentMesh policy or audit snapshot file for security misconfigurations. */
export const scanMeshPolicy = (file: SourceFile): FindingInput[] => {
	const parsed = parseJsonc(file.text);
	if (!isRecord(parsed)) return [];
	const lineOf = lineLocator(file.text);
	const containers = collectCandidateContainers(parsed);

	const findings: FindingInput[] = [];
	const seen = new Set<string>();
	const pushUnique = (key: string, f: FindingInput) => {
		if (seen.has(key)) return;
		seen.add(key);
		findings.push(f);
	};

	// 1. Default action set to "allow" (defeats default-deny egress firewall)
	for (const container of containers) {
		for (const field of ["default_action", "defaultAction"] as const) {
			const val = container[field];
			if (!isAllowAction(val)) continue;
			const line = lineForNeedle(file.text, lineOf, `"${field}"`);
			pushUnique(`default-action:${field}:${line}`, {
				ruleId: `${ID}/default-action-allow`,
				title: `AgentMesh policy sets \`${field}\` to \`"${String(val)}"\``,
				severity: "critical",
				category: "security",
				message: `AgentMesh policy in ${file.path} sets \`${field}\` to \`"${String(val)}"\` instead of \`"deny"\`, defeating the default-deny egress firewall and permitting arbitrary outbound agent traffic.`,
				location: { file: file.path, line },
				evidence: truncate(scrubLine(`"${field}": "${String(val)}"`)),
				remediation:
					'Set `default_action` to `"deny"` and allowlist only required destinations explicitly. Apply and verify with `agentmesh policy set-default deny && agentmesh policy verify`.',
				references: [cweUrl(276), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-276", "owasp-llm06", "agentmesh"],
			});
		}
	}

	// 2. Wildcard egress rules & 5. Cleartext HTTP egress (port 80 on non-localhost)
	const egressRules = collectEgressRules(containers);
	for (const rawRule of egressRules) {
		if (typeof rawRule === "string") {
			const trimmed = rawRule.trim();
			const host = extractHostFromValue(trimmed);
			const line = lineForNeedle(file.text, lineOf, trimmed);
			if (WILDCARD_HOST_RE.test(trimmed) || WILDCARD_HOST_RE.test(host)) {
				pushUnique(`wildcard:${trimmed}:${line}`, {
					ruleId: `${ID}/wildcard-egress`,
					title: `Wildcard egress rule \`${trimmed}\` in AgentMesh policy`,
					severity: "high",
					category: "security",
					message: `Egress rule \`${trimmed}\` in ${file.path} permits unrestricted outbound connections, enabling data exfiltration by compromised agents.`,
					location: { file: file.path, line },
					evidence: truncate(scrubLine(trimmed)),
					remediation:
						"Replace wildcard egress hosts (`*` / `*.*`) with explicit destination hostnames or CIDRs. Update the policy with `agentmesh egress remove '*' && agentmesh policy verify`.",
					references: [cweUrl(284), owaspLlmUrl("llm06")],
					confidence: "high",
					tags: ["cwe-284", "owasp-llm06", "agentmesh"],
				});
			}
			if (HTTP_URL_HOST_RE.test(trimmed) && !LOOPBACK_HOST_RE.test(host)) {
				pushUnique(`cleartext:${trimmed}:${line}`, {
					ruleId: `${ID}/cleartext-http-egress`,
					title: `Cleartext HTTP egress rule to \`${host}\``,
					severity: "medium",
					category: "security",
					message: `Egress rule \`${trimmed}\` in ${file.path} allows unencrypted HTTP traffic to a non-localhost host, exposing agent payloads and tokens in transit.`,
					location: { file: file.path, line },
					evidence: truncate(scrubLine(trimmed)),
					remediation:
						"Use HTTPS (port 443 with TLS) instead of cleartext HTTP (port 80) for non-localhost egress destinations. Update with `agentmesh egress update <host> --port 443 --tls && agentmesh policy verify`.",
					references: [cweUrl(319), owaspUrl("a02")],
					confidence: "high",
					tags: ["cwe-319", "owasp-a02", "agentmesh"],
				});
			}
			continue;
		}

		if (!isRecord(rawRule)) continue;
		if (isDenyAction(rawRule.action) || isDenyAction(rawRule.effect)) continue;

		const hosts = ruleHosts(rawRule);
		const tlsEnabled =
			rawRule.tls === true ||
			rawRule.require_tls === true ||
			rawRule.requireTls === true;
		const proto =
			typeof rawRule.protocol === "string"
				? rawRule.protocol.toLowerCase()
				: typeof rawRule.proto === "string"
					? rawRule.proto.toLowerCase()
					: "";
		const isCleartextPortOrProto =
			!tlsEnabled && (ruleHasPort80(rawRule) || proto === "http");

		for (const rawHost of hosts) {
			const host = extractHostFromValue(rawHost);
			const line = lineForNeedle(file.text, lineOf, rawHost);

			if (WILDCARD_HOST_RE.test(rawHost) || WILDCARD_HOST_RE.test(host)) {
				pushUnique(`wildcard:${rawHost}:${line}`, {
					ruleId: `${ID}/wildcard-egress`,
					title: `Wildcard egress rule \`${rawHost}\` in AgentMesh policy`,
					severity: "high",
					category: "security",
					message: `Egress rule allowing \`${rawHost}\` in ${file.path} permits unrestricted outbound connections, enabling data exfiltration by compromised agents.`,
					location: { file: file.path, line },
					evidence: truncate(scrubLine(`host: "${rawHost}"`)),
					remediation:
						"Replace wildcard egress hosts (`*` / `*.*`) with explicit destination hostnames or CIDRs. Update the policy with `agentmesh egress remove '*' && agentmesh policy verify`.",
					references: [cweUrl(284), owaspLlmUrl("llm06")],
					confidence: "high",
					tags: ["cwe-284", "owasp-llm06", "agentmesh"],
				});
			}

			const isHttpUrl = HTTP_URL_HOST_RE.test(rawHost);
			if (
				(isCleartextPortOrProto || isHttpUrl) &&
				host &&
				!LOOPBACK_HOST_RE.test(host)
			) {
				pushUnique(`cleartext:${host}:${line}`, {
					ruleId: `${ID}/cleartext-http-egress`,
					title: `Cleartext HTTP egress rule to \`${host}\``,
					severity: "medium",
					category: "security",
					message: `Egress rule for \`${host}\` in ${file.path} allows unencrypted HTTP traffic (port 80 without TLS) to a non-localhost destination, exposing agent payloads and tokens in transit.`,
					location: { file: file.path, line },
					evidence: truncate(
						scrubLine(
							`host: "${rawHost}"${ruleHasPort80(rawRule) ? ", port: 80" : ""}`,
						),
					),
					remediation:
						"Use HTTPS (port 443 with TLS) instead of cleartext HTTP (port 80) for non-localhost egress destinations. Update with `agentmesh egress update <host> --port 443 --tls && agentmesh policy verify`.",
					references: [cweUrl(319), owaspUrl("a02")],
					confidence: "high",
					tags: ["cwe-319", "owasp-a02", "agentmesh"],
				});
			}
		}
	}

	// 3. Excessive capability lease TTL (> 86400s / 24h)
	for (const container of containers) {
		for (const field of [
			"max_ttl_secs",
			"maxTtlSecs",
			"lease_ttl_secs",
			"leaseTtlSecs",
			"default_ttl_secs",
			"defaultTtlSecs",
		] as const) {
			const val = container[field];
			if (
				typeof val !== "number" ||
				!Number.isFinite(val) ||
				val <= MAX_ALLOWED_TTL_SECS
			)
				continue;
			const line = lineForNeedle(file.text, lineOf, `"${field}"`);
			pushUnique(`ttl:${field}:${val}:${line}`, {
				ruleId: `${ID}/excessive-lease-ttl`,
				title: `Excessive capability lease TTL (\`${field}: ${val}\`)`,
				severity: "medium",
				category: "security",
				message: `AgentMesh policy in ${file.path} sets \`${field}\` to ${val} seconds (> 24 hours). Long-lived capability leases widen the blast radius if an agent session is compromised.`,
				location: { file: file.path, line },
				evidence: truncate(scrubLine(`"${field}": ${val}`)),
				remediation:
					"Shorten capability lease TTLs to 3600 seconds (1 hour) or less (and never above 86400s). Update with `agentmesh lease set-max-ttl 3600 && agentmesh policy verify`.",
				references: [cweUrl(613), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-613", "owasp-llm06", "agentmesh"],
			});
		}
	}

	// 4. High-privilege capabilities without mobile approval (+ per-capability TTL)
	const capabilities = collectCapabilities(containers);
	for (const cap of capabilities) {
		const line = lineForNeedle(file.text, lineOf, cap.name);
		if (cap.maxTtlSecs !== undefined && cap.maxTtlSecs > MAX_ALLOWED_TTL_SECS) {
			pushUnique(`cap-ttl:${cap.name}:${cap.maxTtlSecs}`, {
				ruleId: `${ID}/excessive-lease-ttl`,
				title: `Excessive lease TTL (${cap.maxTtlSecs}s) for capability \`${cap.name}\``,
				severity: "medium",
				category: "security",
				message: `Capability \`${cap.name}\` in ${file.path} allows lease TTLs up to ${cap.maxTtlSecs} seconds (> 24 hours). Short-lived leases limit exposure if an agent is compromised.`,
				location: { file: file.path, line },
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
			pushUnique(`high-priv:${cap.name}`, {
				ruleId: `${ID}/high-priv-no-approval`,
				title: `High-privilege capability \`${cap.name}\` lacks mobile approval`,
				severity: "medium",
				category: "security",
				message: `High-privilege capability \`${cap.name}\` in ${file.path} does not set \`require_mobile_approval: true\`, allowing unattended agents to exercise sensitive production, write, admin, or SSH access.`,
				location: { file: file.path, line },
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

	// 6. Post-quantum disabled & unverified coordinator mode
	for (const container of containers) {
		for (const field of [
			"post_quantum",
			"postQuantum",
			"pq_enabled",
			"pqEnabled",
		] as const) {
			if (container[field] !== false) continue;
			const line = lineForNeedle(file.text, lineOf, `"${field}"`);
			pushUnique(`pq:${field}:${line}`, {
				ruleId: `${ID}/post-quantum-disabled`,
				title: `Post-quantum cryptography disabled (\`${field}: false\`)`,
				severity: "high",
				category: "security",
				message: `AgentMesh policy in ${file.path} explicitly disables post-quantum key exchange (\`${field}: false\`), weakening mesh tunnel confidentiality against harvest-now-decrypt-later threats.`,
				location: { file: file.path, line },
				evidence: truncate(scrubLine(`"${field}": false`)),
				remediation:
					"Re-enable post-quantum hybrid key exchange (`post_quantum: true` / `pq_enabled: true`). Run `agentmesh crypto enable-pq && agentmesh policy verify`.",
				references: [cweUrl(327), owaspUrl("a02")],
				confidence: "high",
				tags: ["cwe-327", "owasp-a02", "agentmesh"],
			});
		}

		for (const field of [
			"verify_org_signatures",
			"verifyOrgSignatures",
		] as const) {
			if (container[field] !== false) continue;
			const line = lineForNeedle(file.text, lineOf, `"${field}"`);
			pushUnique(`coordinator:${field}:${line}`, {
				ruleId: `${ID}/unverified-coordinator`,
				title: `Unverified coordinator mode (\`${field}: false\`)`,
				severity: "high",
				category: "security",
				message: `AgentMesh policy in ${file.path} disables coordinator organization signature verification (\`${field}: false\`), allowing tampered mesh topologies or policies to be accepted without cryptographic proof.`,
				location: { file: file.path, line },
				evidence: truncate(scrubLine(`"${field}": false`)),
				remediation:
					"Enable coordinator organization signature verification (`verify_org_signatures: true`). Run `agentmesh coordinator verify-signatures --enable && agentmesh policy verify`.",
				references: [cweUrl(345), owaspUrl("a08")],
				confidence: "high",
				tags: ["cwe-345", "owasp-a08", "agentmesh"],
			});
		}
	}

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
