import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
	Exec,
	type ExecOptions,
	type ExecResult,
	Http,
	runAudit,
	Workspaces,
} from "@openaudit/core";
import { Effect, Layer } from "effect";

import { checkov, parseCheckovOutput } from "../src/infra/checkov";
import { fixture, runAuditor } from "./helpers";

interface Call {
	readonly cmd: ReadonlyArray<string>;
	readonly cwd: string | undefined;
}

/** Runs iac.checkov with a fake binary that records each call and prints no findings. */
const runWithFakeCheckov = (target: string, calls: Call[]) =>
	Effect.runPromise(
		runAudit({
			target,
			auditors: [checkov],
			selection: { only: [checkov.id] },
		}).pipe(
			Effect.provide(
				Layer.mergeAll(
					Workspaces.layer,
					Http.layer,
					Layer.succeed(Exec, {
						which: (bin: string) => Effect.succeed(`/usr/local/bin/${bin}`),
						run: (
							cmd: ReadonlyArray<string>,
							options?: ExecOptions | undefined,
						): Effect.Effect<ExecResult> => {
							calls.push({ cmd, cwd: options?.cwd });
							return Effect.succeed({
								code: 0,
								stdout: JSON.stringify({
									check_type: "terraform",
									results: { passed_checks: [], failed_checks: [] },
								}),
								stderr: "",
							});
						},
					}),
				),
			),
		),
	);

const report = (checkType: string, failed: unknown[]) => ({
	check_type: checkType,
	results: { passed_checks: [], failed_checks: failed, skipped_checks: [] },
	summary: { passed: 3, failed: failed.length, skipped: 0 },
});

describe("iac.checkov", () => {
	test("parses multi-framework JSON output", () => {
		const stdout = JSON.stringify([
			report("terraform", [
				{
					check_id: "CKV_AWS_20",
					check_name:
						"S3 Bucket has an ACL defined which allows public READ access.",
					file_path: "/main.tf",
					file_line_range: [7, 10],
					resource: "aws_s3_bucket.site",
					guideline:
						"https://docs.prismacloud.io/en/policy-reference/aws-policies/s3-1-acl-read-permissions-everyone",
					severity: "HIGH",
				},
			]),
			report("kubernetes", [
				{
					check_id: "CKV_K8S_16",
					check_name: "Container should not be privileged",
					file_path: "/k8s/app.yaml",
					file_line_range: [1, 30],
					resource: "Deployment.default.web",
					guideline: null,
					severity: null,
				},
			]),
		]);
		const findings = parseCheckovOutput(`Some banner\n${stdout}`);
		expect(findings).toHaveLength(2);
		expect(findings[0]).toMatchObject({
			ruleId: "iac.checkov/ckv-aws-20",
			severity: "high",
			category: "security",
			location: { file: "main.tf", line: 7 },
			evidence: "aws_s3_bucket.site",
		});
		expect(findings[0]?.references).toHaveLength(1);
		expect(findings[1]).toMatchObject({
			ruleId: "iac.checkov/ckv-k8s-16",
			severity: "medium",
			location: { file: "k8s/app.yaml", line: 1 },
		});
	});

	test("drops Dockerfile checks on source files that only look like Dockerfiles", () => {
		const docker = (file_path: string) => ({
			check_id: "CKV_DOCKER_3",
			check_name: "Ensure that a user for the container has been created",
			file_path,
			file_line_range: [1, 1],
		});
		expect(
			parseCheckovOutput(
				JSON.stringify(
					report("dockerfile", [
						docker("/src/infra/dockerfile.ts"),
						docker("/Dockerfile.prod"),
						docker("/api.dockerfile"),
					]),
				),
			).map((f) => f.location?.file),
		).toEqual(["Dockerfile.prod", "api.dockerfile"]);
	});

	test("handles a single report and an empty summary", () => {
		expect(
			parseCheckovOutput(
				JSON.stringify(
					report("dockerfile", [
						{
							check_id: "CKV_DOCKER_2",
							check_name:
								"Ensure that HEALTHCHECK instructions have been added",
							file_path: "/Dockerfile",
							file_line_range: [1, 5],
							resource: "/Dockerfile.",
						},
					]),
				),
			).map((f) => f.ruleId),
		).toEqual(["iac.checkov/ckv-docker-2"]);
		expect(
			parseCheckovOutput(
				'{"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0}',
			),
		).toEqual([]);
		expect(parseCheckovOutput("")).toEqual([]);
	});

	test("runs from a scratch cwd, never the target, with the absolute root", async () => {
		const root = fixture("infra", "terraform-clean");
		const calls: Call[] = [];
		const report = await runWithFakeCheckov(root, calls);
		expect(report.results[0]?.status).toBe("passed");
		expect(calls).toHaveLength(1);
		const call = calls[0];
		// Checkov reads .checkov.yaml from its cwd, and that can run Python
		// from external-checks-dir, so the target must never be the cwd.
		expect(call?.cwd).toBeDefined();
		expect(call?.cwd).not.toBe(resolve(root));
		expect(call?.cwd?.startsWith(tmpdir())).toBe(true);
		expect(call?.cmd[call.cmd.indexOf("-d") + 1]).toBe(resolve(root));
		expect(call?.cmd).not.toContain(".");
		expect(existsSync(call?.cwd ?? "")).toBe(false);
	});

	test("a file target is passed absolutely, from the scratch cwd", async () => {
		const root = fixture("infra", "terraform-clean");
		const file = join(root, "main.tf");
		const calls: Call[] = [];
		const report = await runWithFakeCheckov(file, calls);
		expect(report.target.type).toBe("file");
		expect(calls[0]?.cmd[calls[0].cmd.indexOf("-f") + 1]).toBe(resolve(file));
		expect(calls[0]?.cwd).not.toBe(resolve(root));
	});

	test("skips gracefully when checkov is not installed", async () => {
		if (Bun.which("checkov")) return;
		const result = await runAuditor(
			checkov,
			fixture("infra", "terraform-clean"),
		);
		expect(result.results[0]?.status).toBe("skipped");
		expect(result.results[0]?.message).toContain("checkov");
	});
});
