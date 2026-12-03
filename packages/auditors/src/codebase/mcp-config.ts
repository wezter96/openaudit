import {
	defineAuditor,
	type FindingInput,
	redact,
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
/*                               agent.mcp-config                             */
/* -------------------------------------------------------------------------- */

const ID = "agent.mcp-config";

/** MCP configuration files checked by this auditor. */
export const MCP_CONFIG_FILE_RE =
	/(?:^|\/)(?:\.mcp\.json|\.cursor\/mcp\.json|claude_desktop_config\.json|\.codex\/config\.toml)$/i;

const SECRET_KEY_RE =
	/(?:^|_|-)(?:API_?KEY|TOKEN|SECRET|PASSW(?:ORD)?|PWD|AUTH|CREDENTIAL|PRIVATE_?KEY|ACCESS_?KEY|BEARER|SIGNING_?KEY|CLIENT_?SECRET)(?:$|_|-)/i;

const SECRET_VALUE_RE =
	/^(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$/;

const PLACEHOLDER_RE =
	/^(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_?ME|REPLACE_?ME|TODO|EXAMPLE|DUMMY|TEST_?ONLY|xxx+|placeholder|\*{3,}|)$/i;

const DANGEROUS_ARG_PATTERNS: ReadonlyArray<{
	readonly re: RegExp;
	readonly label: string;
}> = [
	{
		re: /--dangerously-skip-permissions\b/i,
		label: "--dangerously-skip-permissions",
	},
	{ re: /(?:^|\s)--yolo(?:\s|$|=)/i, label: "--yolo" },
	{ re: /\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b/i, label: "rm -rf" },
];

const HTTP_URL_RE = /\bhttp:\/\/[^\s"'`<>]+/gi;

const LOOPBACK_URL_RE =
	/^http:\/\/(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1|0\.0\.0\.0)(?::\d+)?(?:\/|$|\?|#)/i;

const AGENTVAULT_REMEDIATION =
	"Remove plaintext secrets from MCP config and rotate the exposed credential. Inject secrets at runtime using AgentVault (`vault_run` or the `secure-vault` MCP server) so credentials never sit in plaintext config files.";

const isHardcodedSecret = (key: string, value: string): boolean => {
	const trimmed = value.trim();
	if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return false;
	if (SECRET_VALUE_RE.test(trimmed)) return true;
	return SECRET_KEY_RE.test(key) && trimmed.length >= 6;
};

const lineForNeedle = (
	text: string,
	lineOf: (index: number) => number,
	needle: string,
): number => {
	const idx = text.indexOf(needle);
	return idx === -1 ? 1 : lineOf(idx);
};

interface ParsedServer {
	readonly name: string;
	readonly env: ReadonlyArray<{
		readonly key: string;
		readonly value: string;
		readonly line: number;
	}>;
	readonly args: ReadonlyArray<{
		readonly value: string;
		readonly line: number;
	}>;
	readonly urls: ReadonlyArray<{
		readonly value: string;
		readonly line: number;
	}>;
}

const extractJsonServers = (file: SourceFile): ParsedServer[] => {
	const parsed = parseJsonc(file.text);
	if (!isRecord(parsed)) return [];
	const lineOf = lineLocator(file.text);
	const tables = ["mcpServers", "servers", "mcp_servers"]
		.map((k) => parsed[k])
		.filter(isRecord);
	const servers: ParsedServer[] = [];
	for (const table of tables) {
		for (const [name, raw] of Object.entries(table)) {
			if (!isRecord(raw)) continue;
			const env: Array<{ key: string; value: string; line: number }> = [];
			if (isRecord(raw.env)) {
				for (const [k, v] of Object.entries(raw.env)) {
					if (typeof v === "string")
						env.push({
							key: k,
							value: v,
							line: lineForNeedle(file.text, lineOf, `"${k}"`),
						});
				}
			}
			const args: Array<{ value: string; line: number }> = [];
			if (typeof raw.command === "string")
				args.push({
					value: raw.command,
					line: lineForNeedle(file.text, lineOf, raw.command),
				});
			if (Array.isArray(raw.args)) {
				const joined = raw.args.filter(
					(a): a is string => typeof a === "string",
				);
				for (const a of joined)
					args.push({ value: a, line: lineForNeedle(file.text, lineOf, a) });
				if (joined.length > 1)
					args.push({
						value: joined.join(" "),
						line: lineForNeedle(file.text, lineOf, joined[0] ?? name),
					});
			}
			const urls: Array<{ value: string; line: number }> = [];
			for (const field of [
				"url",
				"serverUrl",
				"baseUrl",
				"endpoint",
				"sseUrl",
			]) {
				const val = raw[field];
				if (typeof val === "string")
					urls.push({
						value: val,
						line: lineForNeedle(file.text, lineOf, val),
					});
			}
			for (const a of args) {
				for (const m of a.value.matchAll(HTTP_URL_RE))
					urls.push({ value: m[0], line: a.line });
			}
			servers.push({ name, env, args, urls });
		}
	}
	return servers;
};

const unquoteToml = (raw: string): string => {
	const trimmed = raw.trim();
	if (
		(trimmed.startsWith('"') && trimmed.endsWith('"')) ||
		(trimmed.startsWith("'") && trimmed.endsWith("'"))
	)
		return trimmed.slice(1, -1);
	return trimmed;
};

/** Minimal line-oriented parser for `.codex/config.toml` `[mcp_servers.*]` tables. */
const extractTomlServers = (file: SourceFile): ParsedServer[] => {
	const map = new Map<
		string,
		{
			env: Array<{ key: string; value: string; line: number }>;
			args: Array<{ value: string; line: number }>;
			urls: Array<{ value: string; line: number }>;
		}
	>();
	const ensure = (name: string) => {
		let entry = map.get(name);
		if (!entry) {
			entry = { env: [], args: [], urls: [] };
			map.set(name, entry);
		}
		return entry;
	};
	let section: { name: string; isEnv: boolean } | undefined;
	const lines = file.text.split("\n");
	for (let i = 0; i < lines.length; i++) {
		const raw = (lines[i] ?? "").replace(/#.*$/, "").trim();
		if (!raw) continue;
		const header = /^\[([^\]]+)\]$/.exec(raw);
		if (header?.[1]) {
			const path = header[1].trim();
			const envMatch = /^mcp_servers\.([^.]+)\.env$/.exec(path);
			const srvMatch = /^mcp_servers\.([^.]+)$/.exec(path);
			if (envMatch?.[1])
				section = { name: unquoteToml(envMatch[1]), isEnv: true };
			else if (srvMatch?.[1])
				section = { name: unquoteToml(srvMatch[1]), isEnv: false };
			else section = undefined;
			continue;
		}
		if (!section) continue;
		const kv = /^([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*(.+)$/.exec(raw);
		if (!kv?.[1] || !kv[2]) continue;
		const key = unquoteToml(kv[1]);
		const val = kv[2].trim();
		const line = i + 1;
		const target = ensure(section.name);
		if (section.isEnv) {
			target.env.push({ key, value: unquoteToml(val), line });
			continue;
		}
		if (key === "command") {
			target.args.push({ value: unquoteToml(val), line });
		} else if (key === "args" && val.startsWith("[")) {
			const items = [...val.matchAll(/"([^"]*)"|'([^']*)'/g)].map(
				(m) => m[1] ?? m[2] ?? "",
			);
			for (const item of items) {
				target.args.push({ value: item, line });
				for (const m of item.matchAll(HTTP_URL_RE))
					target.urls.push({ value: m[0], line });
			}
			if (items.length > 1) target.args.push({ value: items.join(" "), line });
		} else if (key === "url" || key === "serverUrl" || key === "endpoint") {
			target.urls.push({ value: unquoteToml(val), line });
		}
	}
	return [...map.entries()].map(([name, data]) => ({ name, ...data }));
};

/** Scans one MCP config file for hardcoded secrets, dangerous flags, and plaintext HTTP URLs. */
export const scanMcpConfig = (file: SourceFile): FindingInput[] => {
	const servers = file.path.toLowerCase().endsWith(".toml")
		? extractTomlServers(file)
		: extractJsonServers(file);
	const findings: FindingInput[] = [];
	const seen = new Set<string>();
	const pushUnique = (key: string, f: FindingInput) => {
		if (seen.has(key)) return;
		seen.add(key);
		findings.push(f);
	};

	for (const server of servers) {
		for (const { key, value, line } of server.env) {
			if (!isHardcodedSecret(key, value)) continue;
			pushUnique(`secret:${server.name}:${key}:${line}`, {
				ruleId: `${ID}/hardcoded-secret`,
				title: `Hardcoded secret \`${key}\` in MCP server \`${server.name}\``,
				severity: "high",
				category: "security",
				message: `MCP server \`${server.name}\` in ${file.path} stores a hardcoded credential in \`env.${key}\`. Plaintext secrets in MCP configs leak through git commits, backups, and agent context.`,
				location: { file: file.path, line },
				evidence: `${key}=${redact(value)}`,
				remediation: AGENTVAULT_REMEDIATION,
				references: [cweUrl(798), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["secrets", "cwe-798", "owasp-llm06", "mcp"],
			});
		}

		for (const { value, line } of server.args) {
			for (const { re, label } of DANGEROUS_ARG_PATTERNS) {
				if (!re.test(value)) continue;
				pushUnique(`arg:${server.name}:${label}`, {
					ruleId: `${ID}/dangerous-args`,
					title: `Dangerous flag \`${label}\` in MCP server \`${server.name}\``,
					severity: "high",
					category: "security",
					message: `MCP server \`${server.name}\` passes \`${label}\` in its launch arguments, bypassing approval gates or permitting destructive shell execution.`,
					location: { file: file.path, line },
					evidence: truncate(scrubLine(value)),
					remediation:
						"Remove unconstrained approval-bypass or destructive shell flags from MCP server arguments; grant least-privilege tool permissions instead.",
					references: [cweUrl(250), owaspLlmUrl("llm06")],
					confidence: "high",
					tags: ["cwe-250", "owasp-llm06", "mcp"],
				});
			}
		}

		for (const { value, line } of server.urls) {
			if (!/^http:\/\//i.test(value) || LOOPBACK_URL_RE.test(value)) continue;
			pushUnique(`http:${server.name}:${value}:${line}`, {
				ruleId: `${ID}/unencrypted-url`,
				title: `Unencrypted remote MCP URL in \`${server.name}\``,
				severity: "medium",
				category: "security",
				message: `MCP server \`${server.name}\` connects to a remote endpoint over plain \`http://\`, exposing tool calls and credentials in transit.`,
				location: { file: file.path, line },
				evidence: truncate(scrubLine(value)),
				remediation:
					"Switch the remote MCP server URL to `https://` so traffic and authentication tokens are encrypted in transit.",
				references: [cweUrl(319), owaspUrl("a02")],
				confidence: "high",
				tags: ["cwe-319", "owasp-a02", "mcp"],
			});
		}
	}

	return findings;
};

export const mcpConfig = defineAuditor({
	id: ID,
	title: "MCP server configuration security",
	description:
		"Scans MCP configuration files (`.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `.codex/config.toml`) for hardcoded secrets in `env` blocks, dangerous unconstrained flags (`--dangerously-skip-permissions`, `--yolo`, `rm -rf`) in `args`, and unencrypted remote `http://` URLs.",
	categories: ["security"],
	targets: ["codebase"],
	engine: "builtin",
	defaultEnabled: true,
	run: (ctx) =>
		Effect.gen(function* () {
			const ws = yield* requireWorkspace(ctx);
			const files = yield* readTextFiles(
				ws,
				(p) => !isFixturePath(p) && MCP_CONFIG_FILE_RE.test(p),
			);
			if (files.length === 0)
				return yield* skip("No MCP configuration files found");
			return files.flatMap(scanMcpConfig);
		}),
});
