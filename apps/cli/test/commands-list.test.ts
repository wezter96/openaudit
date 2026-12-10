import { describe, expect, test } from "bun:test";
import { type Auditor, defineAuditor } from "@openaudit/core";
import { Effect } from "effect";

import { EXIT, type Io } from "../src/audit";
import { listCommand } from "../src/commands";

const auditor = (over: Partial<Auditor>): Auditor =>
	defineAuditor({
		id: "code.example",
		title: "Example",
		description: "Example auditor",
		categories: ["security"],
		targets: ["codebase"],
		engine: "builtin",
		run: () => Effect.succeed([]),
		...over,
	});

const capture = (): Io & { out: string[]; err: string[] } => {
	const out: string[] = [];
	const err: string[] = [];
	return {
		out,
		err,
		cwd: ".",
		stdout: (text) => {
			out.push(text);
		},
		stderr: (text) => {
			err.push(text);
		},
		stderrIsTTY: false,
	};
};

describe("listCommand", () => {
	test("an unknown target kind is a usage error", () => {
		const io = capture();
		expect(listCommand({ json: false, targetKind: "nope" }, io, [])).toBe(
			EXIT.usage,
		);
		expect(io.err.join("")).toContain('unknown target kind "nope"');
		expect(io.err.join("")).toContain("cloud");
		expect(io.out).toEqual([]);
	});

	test("filters by kind and marks agentic and opt-in auditors", () => {
		const io = capture();
		const code = listCommand({ json: true, targetKind: "url" }, io, [
			auditor({ id: "web.example", targets: ["url"], network: true }),
			auditor({ id: "code.example" }),
			auditor({
				id: "agent.review",
				engine: "agentic",
				targets: ["url"],
				defaultEnabled: true,
			}),
			auditor({
				id: "web.tool",
				targets: ["url"],
				tool: "semgrep",
				defaultEnabled: false,
			}),
		]);
		expect(code).toBe(EXIT.ok);
		const parsed = JSON.parse(io.out.join("")) as {
			auditors: Array<{
				id: string;
				defaultEnabled: boolean;
				network: boolean;
				tool?: string;
			}>;
		};
		expect(parsed.auditors.map((a) => a.id)).toEqual([
			"web.example",
			"agent.review",
			"web.tool",
		]);
		expect(
			parsed.auditors.find((a) => a.id === "agent.review")?.defaultEnabled,
		).toBe(false);
		expect(parsed.auditors.find((a) => a.id === "web.tool")).toMatchObject({
			tool: "semgrep",
			defaultEnabled: false,
		});

		const text = capture();
		listCommand({ json: false, targetKind: "cloud" }, text, [
			auditor({ id: "cloud.example", targets: ["cloud"], tool: "prowler" }),
		]);
		expect(text.out.join("")).toContain("cloud.example");
		expect(text.out.join("")).toContain("needs prowler");
		expect(text.err).toEqual([]);
	});
});
