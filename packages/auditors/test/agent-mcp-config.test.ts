import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { mcpConfig, scanMcpConfig } from "../src/codebase/mcp-config";
import { runAuditor } from "./helpers";

const tmps: string[] = [];
const makeTemp = () => {
	const dir = mkdtempSync(join(tmpdir(), "openaudit-mcp-config-"));
	tmps.push(dir);
	return dir;
};
afterAll(() => {
	for (const d of tmps) rmSync(d, { recursive: true, force: true });
});

describe("agent.mcp-config", () => {
	test("flags hardcoded secrets with AgentVault remediation and redacted evidence", () => {
		const fakeKey = ["sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("");
		const dollar = "$";
		const text = JSON.stringify(
			{
				mcpServers: {
					openai: {
						command: "npx",
						args: ["-y", "@example/mcp@1.0.0"],
						env: {
							OPENAI_API_KEY: fakeKey,
							SAFE_REF: `${dollar}{OPENAI_API_KEY}`,
							EMPTY: "",
						},
					},
				},
			},
			null,
			2,
		);
		const findings = scanMcpConfig({ path: ".mcp.json", text });
		expect(findings).toHaveLength(1);
		const f = findings[0];
		expect(f?.ruleId).toBe("agent.mcp-config/hardcoded-secret");
		expect(f?.severity).toBe("high");
		expect(f?.evidence).not.toContain(fakeKey);
		expect(f?.remediation).toContain("AgentVault");
		expect(f?.remediation).toContain("vault_run");
		expect(f?.remediation).toContain("secure-vault");
		expect(f?.tags).toEqual(expect.arrayContaining(["secrets", "cwe-798"]));
	});

	test("flags dangerous unconstrained flags in MCP server args", () => {
		const text = JSON.stringify(
			{
				mcpServers: {
					agent: {
						command: "claude",
						args: ["--dangerously-skip-permissions", "--yolo"],
					},
					cleaner: {
						command: "sh",
						args: ["-c", "rm -rf /tmp/work"],
					},
				},
			},
			null,
			2,
		);
		const findings = scanMcpConfig({ path: ".cursor/mcp.json", text });
		expect(findings.map((f) => f.ruleId)).toEqual([
			"agent.mcp-config/dangerous-args",
			"agent.mcp-config/dangerous-args",
			"agent.mcp-config/dangerous-args",
		]);
		expect(findings.every((f) => f.severity === "high")).toBe(true);
	});

	test("flags unencrypted remote http:// URLs but allows localhost and https://", () => {
		const text = JSON.stringify(
			{
				mcpServers: {
					remoteBad: { url: "http://mcp.internal.example.com/sse" },
					localOk: { url: "http://localhost:3333/mcp" },
					loopbackOk: { url: "http://127.0.0.1:8080/mcp" },
					httpsOk: { url: "https://mcp.example.com/sse" },
				},
			},
			null,
			2,
		);
		const findings = scanMcpConfig({
			path: "claude_desktop_config.json",
			text,
		});
		expect(findings).toHaveLength(1);
		expect(findings[0]?.ruleId).toBe("agent.mcp-config/unencrypted-url");
		expect(findings[0]?.severity).toBe("medium");
	});

	test("scans .codex/config.toml for secrets, dangerous args, and http URLs", () => {
		const fakeToken = ["ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("");
		const toml = [
			"[mcp_servers.remote]",
			'url = "http://codex-mcp.example.com/rpc"',
			'command = "tool"',
			'args = ["--yolo"]',
			"",
			"[mcp_servers.remote.env]",
			`GITHUB_TOKEN = "${fakeToken}"`,
		].join("\n");
		const findings = scanMcpConfig({ path: ".codex/config.toml", text: toml });
		expect(findings.map((f) => f.ruleId).sort()).toEqual([
			"agent.mcp-config/dangerous-args",
			"agent.mcp-config/hardcoded-secret",
			"agent.mcp-config/unencrypted-url",
		]);
		expect(JSON.stringify(findings)).not.toContain(fakeToken);
	});

	test("runs end-to-end on workspace and skips when no MCP configs exist", async () => {
		const empty = makeTemp();
		writeFileSync(join(empty, "index.ts"), "export const x = 1;\n");
		expect((await runAuditor(mcpConfig, empty)).results[0]?.status).toBe(
			"skipped",
		);

		const repo = makeTemp();
		mkdirSync(join(repo, ".cursor"), { recursive: true });
		writeFileSync(
			join(repo, ".cursor", "mcp.json"),
			JSON.stringify({
				mcpServers: {
					vault: {
						command: "npx",
						args: ["-y", "secure-vault-mcp@1.0.0"],
						env: { VAULT_URL: "https://vault.example.com" },
					},
				},
			}),
		);
		const clean = await runAuditor(mcpConfig, repo);
		expect(clean.results[0]?.status).toBe("passed");
		expect(clean.results[0]?.findings).toEqual([]);
	});
});
