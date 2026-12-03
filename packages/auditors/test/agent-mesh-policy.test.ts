import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	isMeshPolicyPath,
	meshPolicy,
	scanMeshPolicy,
} from "../src/codebase/mesh-policy";
import { runAuditor } from "./helpers";

const tmps: string[] = [];
const makeTemp = () => {
	const dir = mkdtempSync(join(tmpdir(), "openaudit-mesh-policy-"));
	tmps.push(dir);
	return dir;
};
afterAll(() => {
	for (const d of tmps) rmSync(d, { recursive: true, force: true });
});

describe("agent.mesh-policy", () => {
	test("reports zero findings for a hardened AgentMesh policy", () => {
		const text = JSON.stringify(
			{
				default_action: "deny",
				max_ttl_secs: 3600,
				post_quantum: true,
				verify_org_signatures: true,
				egress: [
					{ host: "api.openai.com", port: 443, action: "allow", tls: true },
					{ host: "*.internal.example.com", port: 443, action: "allow" },
					{ host: "localhost", port: 80, action: "allow" },
					{ host: "127.0.0.1", port: 80, action: "allow" },
					{ host: "*", action: "deny" },
				],
				capabilities: [
					{ name: "docs:read", max_ttl_secs: 3600 },
					{
						name: "prod:deploy",
						max_ttl_secs: 1800,
						require_mobile_approval: true,
					},
					{
						name: "ssh:bastion",
						max_ttl_secs: 900,
						require_mobile_approval: true,
					},
				],
			},
			null,
			2,
		);
		expect(scanMeshPolicy({ path: "mesh-policy.json", text })).toEqual([]);
	});

	test("flags default_action / defaultAction set to allow as critical", () => {
		const snake = scanMeshPolicy({
			path: "mesh-policy.json",
			text: JSON.stringify({ default_action: "allow" }, null, 2),
		});
		expect(snake).toHaveLength(1);
		expect(snake[0]?.ruleId).toBe("agent.mesh-policy/default-action-allow");
		expect(snake[0]?.severity).toBe("critical");
		expect(snake[0]?.remediation).toContain("agentmesh");

		const camel = scanMeshPolicy({
			path: "agentmesh.json",
			text: JSON.stringify(
				{ egress: { defaultAction: "allow", rules: [] } },
				null,
				2,
			),
		});
		expect(camel).toHaveLength(1);
		expect(camel[0]?.ruleId).toBe("agent.mesh-policy/default-action-allow");
		expect(camel[0]?.severity).toBe("critical");
	});

	test("flags wildcard egress rules (* and *.*) as high while allowing subdomain patterns and deny rules", () => {
		const text = JSON.stringify(
			{
				default_action: "deny",
				egress: [
					{ host: "*", port: 443, action: "allow" },
					{ host: "*.*", port: 443, action: "allow" },
					{ host: "*.trusted.example.com", port: 443, action: "allow" },
					{ host: "*", action: "deny" },
				],
			},
			null,
			2,
		);
		const findings = scanMeshPolicy({ path: "mesh-policy.json", text });
		expect(findings).toHaveLength(2);
		expect(
			findings.every(
				(f) =>
					f.ruleId === "agent.mesh-policy/wildcard-egress" &&
					f.severity === "high" &&
					f.remediation?.includes("agentmesh"),
			),
		).toBe(true);
	});

	test("flags excessive capability lease TTL (> 86400s) as medium", () => {
		const text = JSON.stringify(
			{
				default_action: "deny",
				max_ttl_secs: 172800,
				capabilities: [
					{ name: "metrics:read", max_ttl_secs: 86400 },
					{ name: "logs:read", max_ttl_secs: 604800 },
				],
			},
			null,
			2,
		);
		const findings = scanMeshPolicy({ path: "mesh-policy.json", text });
		expect(findings).toHaveLength(2);
		expect(
			findings.every(
				(f) =>
					f.ruleId === "agent.mesh-policy/excessive-lease-ttl" &&
					f.severity === "medium" &&
					f.remediation?.includes("agentmesh"),
			),
		).toBe(true);
	});

	test("flags high-privilege capabilities without require_mobile_approval: true as medium", () => {
		const text = JSON.stringify(
			{
				default_action: "deny",
				capabilities: [
					{ name: "prod:deploy", require_mobile_approval: false },
					{ name: "db:write" },
					{ name: "org:admin" },
					{ name: "ssh:*" },
					{ name: "prod:restart", require_mobile_approval: true },
					{ name: "dev:read" },
				],
			},
			null,
			2,
		);
		const findings = scanMeshPolicy({ path: "mesh-policy.json", text });
		expect(findings).toHaveLength(4);
		expect(
			findings.every(
				(f) =>
					f.ruleId === "agent.mesh-policy/high-priv-no-approval" &&
					f.severity === "medium" &&
					f.remediation?.includes("agentmesh"),
			),
		).toBe(true);
	});

	test("flags cleartext HTTP egress (port 80 on non-localhost) without TLS as medium", () => {
		const text = JSON.stringify(
			{
				default_action: "deny",
				egress: [
					{ host: "api.insecure.example.com", port: 80, action: "allow" },
					{ host: "localhost", port: 80, action: "allow" },
					{ host: "127.0.0.1", port: 80, action: "allow" },
					{ host: "api.secure.example.com", port: 443, action: "allow" },
					{
						host: "upgraded.example.com",
						port: 80,
						tls: true,
						action: "allow",
					},
				],
			},
			null,
			2,
		);
		const findings = scanMeshPolicy({ path: "mesh-policy.json", text });
		expect(findings).toHaveLength(1);
		expect(findings[0]?.ruleId).toBe("agent.mesh-policy/cleartext-http-egress");
		expect(findings[0]?.severity).toBe("medium");
		expect(findings[0]?.remediation).toContain("agentmesh");
	});

	test("flags post_quantum / pq_enabled false and verify_org_signatures false as high", () => {
		const text = JSON.stringify(
			{
				schema: "agentmesh.audit.v1",
				policy: {
					default_action: "deny",
					post_quantum: false,
				},
				crypto: {
					pq_enabled: false,
				},
				coordinator: {
					verify_org_signatures: false,
				},
			},
			null,
			2,
		);
		const findings = scanMeshPolicy({ path: "agentmesh-audit.json", text });
		expect(findings.map((f) => f.ruleId).sort()).toEqual([
			"agent.mesh-policy/post-quantum-disabled",
			"agent.mesh-policy/post-quantum-disabled",
			"agent.mesh-policy/unverified-coordinator",
		]);
		expect(findings.every((f) => f.severity === "high")).toBe(true);
		expect(findings.every((f) => f.remediation?.includes("agentmesh"))).toBe(
			true,
		);
	});

	test("enforces filename patterns, max depth 3, and directory exclusions", () => {
		expect(isMeshPolicyPath("mesh-policy.json")).toBe(true);
		expect(isMeshPolicyPath("agentmesh.json")).toBe(true);
		expect(isMeshPolicyPath("agentmesh-audit.json")).toBe(true);
		expect(isMeshPolicyPath("deploy/prod.mesh-policy.json")).toBe(true);
		expect(isMeshPolicyPath("a/b/c/mesh-policy.json")).toBe(true);
		expect(isMeshPolicyPath("a/b/c/d/mesh-policy.json")).toBe(false);
		expect(isMeshPolicyPath("node_modules/pkg/mesh-policy.json")).toBe(false);
		expect(isMeshPolicyPath("target/debug/mesh-policy.json")).toBe(false);
		expect(isMeshPolicyPath(".git/mesh-policy.json")).toBe(false);
		expect(isMeshPolicyPath("fixtures/mesh-policy.json")).toBe(false);
		expect(isMeshPolicyPath("package.json")).toBe(false);
	});

	test("runs end-to-end on workspace and skips when no policy files exist", async () => {
		const empty = makeTemp();
		writeFileSync(join(empty, "index.ts"), "export const x = 1;\n");
		expect((await runAuditor(meshPolicy, empty)).results[0]?.status).toBe(
			"skipped",
		);

		const repo = makeTemp();
		mkdirSync(join(repo, "config"), { recursive: true });
		writeFileSync(
			join(repo, "config", "prod.mesh-policy.json"),
			JSON.stringify({
				default_action: "deny",
				max_ttl_secs: 3600,
				post_quantum: true,
				verify_org_signatures: true,
				egress: [{ host: "api.example.com", port: 443, action: "allow" }],
			}),
		);
		const clean = await runAuditor(meshPolicy, repo);
		expect(clean.results[0]?.status).toBe("passed");
		expect(clean.results[0]?.findings).toEqual([]);

		// Deeply nested file beyond depth 3 is ignored
		mkdirSync(join(repo, "a", "b", "c", "d"), { recursive: true });
		writeFileSync(
			join(repo, "a", "b", "c", "d", "mesh-policy.json"),
			JSON.stringify({ default_action: "allow" }),
		);
		const stillClean = await runAuditor(meshPolicy, repo);
		expect(stillClean.results[0]?.status).toBe("passed");
		expect(stillClean.results[0]?.findings).toEqual([]);
	});
});
