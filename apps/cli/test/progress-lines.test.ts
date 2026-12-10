import { describe, expect, test } from "bun:test";
import {
	type Auditor,
	type AuditorResult,
	defineAuditor,
} from "@openaudit/core";
import { Effect } from "effect";

import { createProgress } from "../src/progress";

const auditor = (id: string): Auditor =>
	defineAuditor({
		id,
		title: id,
		description: id,
		categories: ["security"],
		targets: ["codebase"],
		engine: "builtin",
		run: () => Effect.succeed([]),
	});

const finished = (over: Partial<AuditorResult>): AuditorResult => ({
	auditor: "code.x",
	title: "X",
	engine: "builtin",
	categories: ["security"],
	status: "passed",
	durationMs: 4,
	findings: [],
	...over,
});

const render = (color: boolean) => {
	let out = "";
	const progress = createProgress({
		color,
		write: (text) => {
			out += text;
		},
	});
	return {
		progress,
		text: () => out,
	};
};

describe("createProgress", () => {
	test("shows three running auditors and a count of the rest", () => {
		const { progress, text } = render(false);
		for (const id of ["a", "b", "c", "d"])
			progress.onEvent({ type: "start", auditor: auditor(id) });
		progress.stop();
		expect(text()).toContain("[0 done] a, b, c +1");
		expect(text()).not.toContain("a, b, c, d");
		expect(text().endsWith("\r\x1b[K")).toBe(true);
	});

	test("prints one mark per status and clips a long detail", () => {
		const { progress, text } = render(true);
		progress.onEvent({
			type: "finish",
			result: finished({
				status: "passed",
				findings: [
					{
						ruleId: "code.x/rule",
						title: "t",
						severity: "info",
						category: "security",
						message: "m",
						auditor: "code.x",
						fingerprint: "fp",
					},
				],
			}),
		});
		const one = {
			ruleId: "code.x/rule",
			title: "t",
			severity: "low" as const,
			category: "security" as const,
			message: "m",
			auditor: "code.x",
			fingerprint: "a",
		};
		progress.onEvent({
			type: "finish",
			result: finished({
				status: "failed",
				findings: [one, { ...one, fingerprint: "b" }],
			}),
		});
		progress.onEvent({
			type: "finish",
			result: finished({ status: "error" }),
		});
		progress.onEvent({
			type: "finish",
			result: finished({
				status: "skipped",
				message: "m".repeat(120),
			}),
		});
		progress.stop();
		const out = text();
		expect(out).toContain("\x1b[32m✓\x1b[0m");
		expect(out).toContain("1 finding ·");
		expect(out).toContain("\x1b[31m✗\x1b[0m");
		expect(out).toContain("2 findings ·");
		expect(out).toContain("\x1b[31m!\x1b[0m");
		expect(out).toContain("error ·");
		expect(out).toContain(`${"m".repeat(90)}…`);
		expect(out).not.toContain("m".repeat(100));
	});
});
