import { describe, expect, test } from "bun:test";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	changedFilesSince,
	GIT_HARDENING_ENV,
	GitError,
	limitToChangedFiles,
} from "../src/git";
import type { AuditorResult, Finding, Report } from "../src/model";
import { summarize } from "../src/scoring";

const git = (cwd: string, ...args: string[]) => {
	const r = Bun.spawnSync(["git", "-C", cwd, ...args], {
		env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", HOME: cwd },
	});
	if (r.exitCode !== 0) throw new Error(r.stderr.toString());
};

const repo = () => {
	const dir = mkdtempSync(join(tmpdir(), "oa-git-"));
	git(dir, "init", "-q", "-b", "main");
	git(dir, "config", "user.email", "t@t");
	git(dir, "config", "user.name", "t");
	writeFileSync(join(dir, "a.ts"), "a\n");
	writeFileSync(join(dir, "gone.ts"), "x\n");
	git(dir, "add", ".");
	git(dir, "commit", "-qm", "base");
	git(dir, "checkout", "-qb", "feature");
	writeFileSync(join(dir, "a.ts"), "a2\n");
	writeFileSync(join(dir, "b.ts"), "b\n");
	git(dir, "rm", "-q", "gone.ts");
	git(dir, "add", ".");
	git(dir, "commit", "-qm", "change");
	return dir;
};

describe("changedFilesSince", () => {
	test("lists added and modified files since the merge base, not deleted ones", async () => {
		const dir = repo();
		try {
			expect(await changedFilesSince(dir, "main")).toEqual(["a.ts", "b.ts"]);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("rejects refs that look like options or ranges", async () => {
		for (const ref of ["--output=/tmp/x", "main..HEAD", "a b", ""])
			await expect(changedFilesSince(".", ref)).rejects.toBeInstanceOf(
				GitError,
			);
	});

	test("replace refs in the target cannot hide changed files", async () => {
		const dir = repo();
		try {
			// A commit with main's tree, parented on main, standing in for HEAD.
			const swap = Bun.spawnSync(
				[
					"git",
					"-C",
					dir,
					"commit-tree",
					"-p",
					"main",
					"-m",
					"x",
					"main^{tree}",
				],
				{ env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", HOME: dir } },
			)
				.stdout.toString()
				.trim();
			git(dir, "replace", "HEAD", swap);
			expect(await changedFilesSince(dir, "main")).toEqual(["a.ts", "b.ts"]);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("grafts in the target cannot hide changed files", async () => {
		const dir = repo();
		try {
			// Graft HEAD in as main's parent, so the merge base becomes HEAD.
			const sha = (ref: string) =>
				Bun.spawnSync(["git", "-C", dir, "rev-parse", ref])
					.stdout.toString()
					.trim();
			mkdirSync(join(dir, ".git", "info"), { recursive: true });
			writeFileSync(
				join(dir, ".git", "info", "grafts"),
				`${sha("main")} ${sha("HEAD")}\n`,
			);
			expect(await changedFilesSince(dir, "main")).toEqual(["a.ts", "b.ts"]);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("hostile git config in the target never runs", async () => {
		const dir = repo();
		const marker = join(dir, "pwned");
		try {
			git(dir, "config", "core.fsmonitor", `touch ${marker}`);
			git(dir, "config", "filter.x.clean", `touch ${marker}; cat`);
			git(dir, "config", "diff.x.textconv", `touch ${marker}; cat`);
			writeFileSync(join(dir, ".gitattributes"), "* filter=x diff=x\n");
			writeFileSync(join(dir, "a.ts"), "dirty working tree\n");
			await changedFilesSince(dir, "main");
			expect(existsSync(marker)).toBe(false);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

const finding = (over: Partial<Finding>): Finding => ({
	ruleId: "code.x/rule",
	title: "t",
	severity: "high",
	category: "security",
	message: "m",
	auditor: "code.x",
	fingerprint: over.location?.file ?? "none",
	...over,
});

const reportWith = (findings: Finding[]): Report => {
	const results: AuditorResult[] = [
		{
			auditor: "code.x",
			title: "X",
			engine: "builtin",
			categories: ["security"],
			status: "failed",
			durationMs: 1,
			findings,
		},
	];
	return {
		schemaVersion: "1",
		tool: { name: "openaudit", version: "0.0.0" },
		target: {
			input: ".",
			type: "directory",
			kinds: ["codebase"],
			technologies: [],
		},
		startedAt: "2026-01-01T00:00:00.000Z",
		finishedAt: "2026-01-01T00:00:01.000Z",
		durationMs: 1,
		summary: summarize(results),
		results,
	};
};

describe("limitToChangedFiles", () => {
	test("keeps findings in the diff, including a leading ./", () => {
		const report = reportWith([
			finding({ location: { file: "./new.js" } }),
			finding({ location: { file: "old.js" } }),
			finding({}),
		]);
		const out = limitToChangedFiles(report, "main", ["new.js"]);
		expect(
			out.results.flatMap((r) => r.findings).map((f) => f.location?.file),
		).toEqual(["./new.js"]);
		expect(out.diff).toEqual({ base: "main", changedFiles: 1 });
		expect(out.suppressed).toEqual([
			{ source: "--diff main", rules: 0, paths: 2, fingerprints: 0 },
		]);
		expect(out.summary.counts.high).toBe(1);
	});

	test("adds no suppression when every finding is in the diff", () => {
		const report = reportWith([finding({ location: { file: "new.js" } })]);
		const out = limitToChangedFiles(report, "main", ["new.js"]);
		expect(out.suppressed).toBeUndefined();
		expect(out.results[0]?.status).toBe("failed");
	});
});

describe("GIT_HARDENING_ENV", () => {
	test("blocks lazy fetches from a partial clone's promisor remote", () => {
		// A lazy fetch would contact a remote the target chose and could run
		// its core.sshCommand; audits only ever read local objects.
		expect(GIT_HARDENING_ENV.GIT_NO_LAZY_FETCH).toBe("1");
	});
});
