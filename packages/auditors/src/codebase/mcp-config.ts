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

const URL_FIELDS = ["url", "serverUrl", "baseUrl", "endpoint", "sseUrl"];
const TOML_URL_KEYS = new Set(["url", "serverUrl", "endpoint"]);
const QUOTES = new Set(['"', "'"]);

const AGENTVAULT_REMEDIATION =
	"Remove plaintext secrets from MCP config and rotate the exposed credential. Inject secrets at runtime using AgentVault (`vault_run` or the `secure-vault` MCP server) so credentials never sit in plaintext config files.";

interface TextIndex {
	readonly text: string;
	readonly lineOf: (index: number) => number;
}

interface EnvEntry {
	readonly key: string;
	readonly value: string;
	readonly line: number;
}

interface ValueLine {
	readonly value: string;
	readonly line: number;
}

interface ParsedServer {
	readonly name: string;
	readonly env: ReadonlyArray<EnvEntry>;
	readonly args: ReadonlyArray<ValueLine>;
	readonly urls: ReadonlyArray<ValueLine>;
}

interface MutableServer {
	readonly env: EnvEntry[];
	readonly args: ValueLine[];
	readonly urls: ValueLine[];
}

interface TomlSection {
	readonly name: string;
	readonly isEnv: boolean;
}

interface ScanCtx {
	readonly path: string;
	readonly pushUnique: (key: string, f: FindingInput) => void;
}

const isHardcodedSecret = (entry: EnvEntry): boolean => {
	const trimmed = entry.value.trim();
	if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return false;
	if (SECRET_VALUE_RE.test(trimmed)) return true;
	return SECRET_KEY_RE.test(entry.key) && trimmed.length >= 6;
};

const lineForNeedle = (index: TextIndex, needle: string): number => {
	const idx = index.text.indexOf(needle);
	return idx === -1 ? 1 : index.lineOf(idx);
};

const extractJsonEnv = (
	raw: Record<string, unknown>,
	index: TextIndex,
): EnvEntry[] => {
	if (!isRecord(raw.env)) return [];
	const env: EnvEntry[] = [];
	for (const [key, value] of Object.entries(raw.env)) {
		if (typeof value !== "string") continue;
		env.push({ key, value, line: lineForNeedle(index, `"${key}"`) });
	}
	return env;
};

const extractJsonArgs = (
	raw: Record<string, unknown>,
	name: string,
	index: TextIndex,
): ValueLine[] => {
	const args: ValueLine[] = [];
	if (typeof raw.command === "string") {
		args.push({ value: raw.command, line: lineForNeedle(index, raw.command) });
	}
	if (!Array.isArray(raw.args)) return args;
	const joined = raw.args.filter((a): a is string => typeof a === "string");
	for (const value of joined) {
		args.push({ value, line: lineForNeedle(index, value) });
	}
	if (joined.length > 1) {
		args.push({
			value: joined.join(" "),
			line: lineForNeedle(index, joined[0] ?? name),
		});
	}
	return args;
};

const extractUrlsFromArgs = (args: ReadonlyArray<ValueLine>): ValueLine[] =>
	args.flatMap((arg) =>
		[...arg.value.matchAll(HTTP_URL_RE)].map((m) => ({
			value: m[0],
			line: arg.line,
		})),
	);

const extractJsonUrls = (
	raw: Record<string, unknown>,
	args: ReadonlyArray<ValueLine>,
	index: TextIndex,
): ValueLine[] => {
	const urls = extractUrlsFromArgs(args);
	for (const field of URL_FIELDS) {
		const val = raw[field];
		if (typeof val === "string") {
			urls.push({ value: val, line: lineForNeedle(index, val) });
		}
	}
	return urls;
};

const parseJsonServer = (
	name: string,
	raw: Record<string, unknown>,
	index: TextIndex,
): ParsedServer => {
	const args = extractJsonArgs(raw, name, index);
	return {
		name,
		env: extractJsonEnv(raw, index),
		args,
		urls: extractJsonUrls(raw, args, index),
	};
};

const extractJsonServers = (file: SourceFile): ParsedServer[] => {
	const parsed = parseJsonc(file.text);
	if (!isRecord(parsed)) return [];
	const index: TextIndex = { text: file.text, lineOf: lineLocator(file.text) };
	const tables = ["mcpServers", "servers", "mcp_servers"]
		.map((k) => parsed[k])
		.filter(isRecord);
	const servers: ParsedServer[] = [];
	for (const table of tables) {
		for (const [name, raw] of Object.entries(table)) {
			if (isRecord(raw)) servers.push(parseJsonServer(name, raw, index));
		}
	}
	return servers;
};

const unquoteToml = (raw: string): string => {
	const trimmed = raw.trim();
	const first = trimmed[0] ?? "";
	if (!QUOTES.has(first)) return trimmed;
	return trimmed.length >= 2 && trimmed.endsWith(first)
		? trimmed.slice(1, -1)
		: trimmed;
};

const parseTomlSection = (headerPath: string): TomlSection | undefined => {
	const envMatch = /^mcp_servers\.([^.]+)\.env$/.exec(headerPath);
	if (envMatch?.[1]) {
		return { name: unquoteToml(envMatch[1]), isEnv: true };
	}
	const srvMatch = /^mcp_servers\.([^.]+)$/.exec(headerPath);
	if (srvMatch?.[1]) {
		return { name: unquoteToml(srvMatch[1]), isEnv: false };
	}
	return undefined;
};

const applyTomlArgs = (
	target: MutableServer,
	val: string,
	line: number,
): void => {
	const items = [...val.matchAll(/"([^"]*)"|'([^']*)'/g)].map(
		(m) => m[1] ?? m[2] ?? "",
	);
	for (const item of items) {
		target.args.push({ value: item, line });
		for (const m of item.matchAll(HTTP_URL_RE)) {
			target.urls.push({ value: m[0], line });
		}
	}
	if (items.length > 1) target.args.push({ value: items.join(" "), line });
};

const applyTomlKv = (
	target: MutableServer,
	section: TomlSection,
	entry: EnvEntry,
): void => {
	if (section.isEnv) {
		target.env.push({
			key: entry.key,
			value: unquoteToml(entry.value),
			line: entry.line,
		});
		return;
	}
	if (entry.key === "command") {
		target.args.push({ value: unquoteToml(entry.value), line: entry.line });
		return;
	}
	if (entry.key === "args" && entry.value.startsWith("[")) {
		applyTomlArgs(target, entry.value, entry.line);
		return;
	}
	if (TOML_URL_KEYS.has(entry.key)) {
		target.urls.push({ value: unquoteToml(entry.value), line: entry.line });
	}
};

const ensureTomlServer = (
	map: Map<string, MutableServer>,
	name: string,
): MutableServer => {
	let entry = map.get(name);
	if (!entry) {
		entry = { env: [], args: [], urls: [] };
		map.set(name, entry);
	}
	return entry;
};

const parseTomlKv = (raw: string, line: number): EnvEntry | undefined => {
	const kv = /^([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*(.+)$/.exec(raw);
	if (!kv?.[1] || !kv[2]) return undefined;
	return { key: unquoteToml(kv[1]), value: kv[2].trim(), line };
};

/** Minimal line-oriented parser for `.codex/config.toml` `[mcp_servers.*]` tables. */
const extractTomlServers = (file: SourceFile): ParsedServer[] => {
	const map = new Map<string, MutableServer>();
	let section: TomlSection | undefined;
	const lines = file.text.split("\n");
	for (let i = 0; i < lines.length; i++) {
		const raw = (lines[i] ?? "").replace(/#.*$/, "").trim();
		const header = /^\[([^\]]+)\]$/.exec(raw);
		if (header?.[1]) {
			section = parseTomlSection(header[1].trim());
			continue;
		}
		if (!section) continue;
		const entry = parseTomlKv(raw, i + 1);
		if (entry) applyTomlKv(ensureTomlServer(map, section.name), section, entry);
	}
	return [...map.entries()].map(([name, data]) => ({ name, ...data }));
};

const scanServerSecrets = (ctx: ScanCtx, server: ParsedServer): void => {
	for (const entry of server.env) {
		if (!isHardcodedSecret(entry)) continue;
		ctx.pushUnique(`secret:${server.name}:${entry.key}:${entry.line}`, {
			ruleId: `${ID}/hardcoded-secret`,
			title: `Hardcoded secret \`${entry.key}\` in MCP server \`${server.name}\``,
			severity: "high",
			category: "security",
			message: `MCP server \`${server.name}\` in ${ctx.path} stores a hardcoded credential in \`env.${entry.key}\`. Plaintext secrets in MCP configs leak through git commits, backups, and agent context.`,
			location: { file: ctx.path, line: entry.line },
			evidence: `${entry.key}=${redact(entry.value)}`,
			remediation: AGENTVAULT_REMEDIATION,
			references: [cweUrl(798), owaspLlmUrl("llm06")],
			confidence: "high",
			tags: ["secrets", "cwe-798", "owasp-llm06", "mcp"],
		});
	}
};

const scanServerArgs = (ctx: ScanCtx, server: ParsedServer): void => {
	for (const { value, line } of server.args) {
		for (const { re, label } of DANGEROUS_ARG_PATTERNS) {
			if (!re.test(value)) continue;
			ctx.pushUnique(`arg:${server.name}:${label}`, {
				ruleId: `${ID}/dangerous-args`,
				title: `Dangerous flag \`${label}\` in MCP server \`${server.name}\``,
				severity: "high",
				category: "security",
				message: `MCP server \`${server.name}\` passes \`${label}\` in its launch arguments, bypassing approval gates or permitting destructive shell execution.`,
				location: { file: ctx.path, line },
				evidence: truncate(scrubLine(value)),
				remediation:
					"Remove unconstrained approval-bypass or destructive shell flags from MCP server arguments; grant least-privilege tool permissions instead.",
				references: [cweUrl(250), owaspLlmUrl("llm06")],
				confidence: "high",
				tags: ["cwe-250", "owasp-llm06", "mcp"],
			});
		}
	}
};

const scanServerUrls = (ctx: ScanCtx, server: ParsedServer): void => {
	for (const { value, line } of server.urls) {
		if (!/^http:\/\//i.test(value) || LOOPBACK_URL_RE.test(value)) continue;
		ctx.pushUnique(`http:${server.name}:${value}:${line}`, {
			ruleId: `${ID}/unencrypted-url`,
			title: `Unencrypted remote MCP URL in \`${server.name}\``,
			severity: "medium",
			category: "security",
			message: `MCP server \`${server.name}\` connects to a remote endpoint over plain \`http://\`, exposing tool calls and credentials in transit.`,
			location: { file: ctx.path, line },
			evidence: truncate(scrubLine(value)),
			remediation:
				"Switch the remote MCP server URL to `https://` so traffic and authentication tokens are encrypted in transit.",
			references: [cweUrl(319), owaspUrl("a02")],
			confidence: "high",
			tags: ["cwe-319", "owasp-a02", "mcp"],
		});
	}
};

/** Scans one MCP config file for hardcoded secrets, dangerous flags, and plaintext HTTP URLs. */
export const scanMcpConfig = (file: SourceFile): FindingInput[] => {
	const servers = file.path.toLowerCase().endsWith(".toml")
		? extractTomlServers(file)
		: extractJsonServers(file);
	const findings: FindingInput[] = [];
	const seen = new Set<string>();
	const ctx: ScanCtx = {
		path: file.path,
		pushUnique: (key, f) => {
			if (seen.has(key)) return;
			seen.add(key);
			findings.push(f);
		},
	};
	for (const server of servers) {
		scanServerSecrets(ctx, server);
		scanServerArgs(ctx, server);
		scanServerUrls(ctx, server);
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
