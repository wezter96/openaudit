import { lstat, mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { type AuditContext, AuditorError } from "@openaudit/core";
import { Effect } from "effect";

import { withTempDir } from "../../tool";
import { confineGitDir, gitHardeningEnv } from "../secrets-history";

/** A path on disk: the target root, a git directory or the git binary. */
type Dir = string;
/** A commit id, 40 or 64 hex characters. */
type ObjectId = string;
/** A full ref name such as `refs/heads/main`. */
type RefName = string;
type GitOutput = string;
type EpochSeconds = number;

/** One commit and the files it touched. */
export interface Commit {
	readonly hash: string;
	readonly author: string;
	/** Seconds since the epoch. */
	readonly time: number;
	readonly files: ReadonlyArray<string>;
}

export type History =
	| { readonly commits: ReadonlyArray<Commit> }
	| { readonly unavailable: string };

export const HISTORY_DAYS = 365;
const MAX_COMMITS = 10_000;

const RECORD = "\u001e";
const FIELD = "\u001f";

/** Parses `git log --format=%x1e%H%x1f%aN%x1f%at --name-only` output. */
export const parseGitLog = (stdout: GitOutput): Commit[] =>
	stdout
		.split(RECORD)
		.slice(1)
		.flatMap((record) => {
			const [head = "", ...names] = record.split("\n");
			const [hash, author, time] = head.split(FIELD);
			if (!hash || author === undefined) return [];
			const files = names.filter((n) => n && !n.startsWith('"'));
			return [{ hash, author, time: Number(time) || 0, files }];
		});

/**
 * Settings that could make `git log` run a program or read a file named by
 * the target's own config. The environment overrides the repository config.
 */
const LOG_HARDENING: ReadonlyArray<readonly [string, string]> = [
	["log.showSignature", "false"],
	["core.pager", "cat"],
	["core.quotePath", "true"],
	["log.mailmap", "false"],
];

const commonDirOf = async (gitDir: Dir) => {
	const common = await readFile(join(gitDir, "commondir"), "utf8").catch(
		() => undefined,
	);
	return common === undefined
		? gitDir
		: resolve(gitDir, common.replace(/[\r\n]+$/, ""));
};

const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const REF = /^refs\/[\w./-]+$/;

const readTrimmed = (path: Dir) =>
	readFile(path, "utf8").then(
		(text) => text.trim(),
		() => undefined,
	);

/** A branch's commit, from its loose ref file or from `packed-refs`. */
const refCommit = async (common: Dir, ref: RefName) => {
	if (!REF.test(ref) || ref.includes("..")) return undefined;
	const loose = await readTrimmed(join(common, ref));
	if (loose !== undefined) return loose;
	const packed = (await readTrimmed(join(common, "packed-refs"))) ?? "";
	const line = packed.split("\n").find((l) => l.endsWith(` ${ref}`));
	return line?.split(" ")[0];
};

/**
 * The commit HEAD points to, read from the files rather than asked of git,
 * so git never loads the target's configuration.
 */
export const headCommit = async (
	gitDir: Dir,
	common: Dir,
): Promise<ObjectId | undefined> => {
	const head = (await readTrimmed(join(gitDir, "HEAD"))) ?? "";
	const ref = /^ref: (.+)$/.exec(head)?.[1];
	const id = ref === undefined ? head : await refCommit(common, ref);
	return id !== undefined && OBJECT_ID.test(id) ? id : undefined;
};

/**
 * A throwaway git directory that borrows only the target's objects: an empty
 * config, HEAD at the commit to read, and the target's shallow list.
 */
const scratchGitDir = async (dir: Dir, common: Dir, head: ObjectId) => {
	await mkdir(join(dir, "refs"), { recursive: true });
	const format =
		head.length === 64
			? "\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n"
			: "\trepositoryformatversion = 0\n";
	await writeFile(join(dir, "config"), `[core]\n\tbare = true\n${format}`);
	await writeFile(join(dir, "HEAD"), `${head}\n`);
	const shallow = await readFile(join(common, "shallow")).catch(
		() => undefined,
	);
	if (shallow) await writeFile(join(dir, "shallow"), shallow);
};

const logArgs = (git: Dir, since: EpochSeconds, head: ObjectId) => [
	git,
	"log",
	"--no-merges",
	"--no-renames",
	"--no-show-signature",
	"--no-ext-diff",
	"--no-textconv",
	"--no-mailmap",
	`--since=${since}`,
	`--max-count=${MAX_COMMITS}`,
	`--format=${RECORD}%H${FIELD}%aN${FIELD}%at`,
	"--name-only",
	head,
	"--",
];

const runLog = (ctx: AuditContext, git: Dir, common: Dir, head: ObjectId) =>
	withTempDir("openaudit-history-", (tmp) =>
		Effect.gen(function* () {
			const dir = join(tmp, "git");
			yield* Effect.promise(() => scratchGitDir(dir, common, head));
			const since = Math.floor(Date.now() / 1000) - HISTORY_DAYS * 86_400;
			return yield* ctx.exec.run(logArgs(git, since, head), {
				cwd: tmp,
				timeoutMs: 120_000,
				env: {
					...gitHardeningEnv(tmp, LOG_HARDENING),
					GIT_DIR: dir,
					GIT_COMMON_DIR: dir,
					GIT_OBJECT_DIRECTORY: join(common, "objects"),
					GIT_ALTERNATE_OBJECT_DIRECTORIES: "",
					GIT_PAGER: "cat",
				},
			});
		}),
	);

const safeRealpath = (p: string): Promise<string | undefined> =>
	realpath(p).catch(() => undefined);

const realDirectory = async (p: string): Promise<Dir | undefined> => {
	const real = await safeRealpath(p);
	if (!real) return undefined;
	const st = await lstat(real).catch(() => undefined);
	return st?.isDirectory() ? real : undefined;
};

const readGitfilePointer = async (
	dotGit: string,
): Promise<string | undefined> => {
	const st = await lstat(dotGit).catch(() => undefined);
	if (!st?.isFile() || st.isSymbolicLink()) return undefined;
	const text = await readFile(dotGit, "utf8").catch(() => undefined);
	return text ? /^gitdir: (.+)$/m.exec(text)?.[1]?.trim() : undefined;
};

const verifyBackRef = async (gitDir: Dir, dotGit: string): Promise<boolean> => {
	const backRef = await readTrimmed(join(gitDir, "gitdir"));
	if (!backRef) return false;
	const [backTarget, realDotGit] = await Promise.all([
		safeRealpath(resolve(gitDir, backRef)),
		safeRealpath(dotGit),
	]);
	return Boolean(backTarget && backTarget === realDotGit);
};

/**
 * Resolves a genuine linked git worktree where `.git` is a regular file
 * (`gitdir: /path/to/.git/worktrees/<name>`). Verifies bidirectional linkage
 * (`<gitdir>/gitdir` points back to `<root>/.git`) so a hostile repository
 * cannot aim a gitfile at an unrelated repository on disk.
 */
const resolveLinkedWorktree = async (
	root: Dir,
): Promise<{ readonly gitDir: Dir; readonly common: Dir } | undefined> => {
	const top = await safeRealpath(root);
	if (!top) return undefined;
	const dotGit = join(top, ".git");
	const pointer = await readGitfilePointer(dotGit);
	if (!pointer) return undefined;
	const gitDir = await realDirectory(resolve(top, pointer));
	if (!gitDir || !(await verifyBackRef(gitDir, dotGit))) return undefined;
	const common = await realDirectory(await commonDirOf(gitDir));
	return common ? { gitDir, common } : undefined;
};

/**
 * The last year of non-merge commits on HEAD. `confineGitDir` first checks
 * the target's git directory stays inside the target (falling back to a
 * bidirectionally verified linked git worktree); git then runs on a scratch
 * git directory that borrows only the target's objects, so the target's
 * config, hooks and attributes are never read. `git log --name-only` compares
 * commits, never the working tree.
 */
export const readHistory = (
	ctx: AuditContext,
	root: Dir,
): Effect.Effect<History, AuditorError> =>
	Effect.gen(function* () {
		const git = yield* ctx.exec.which("git");
		if (!git) return { unavailable: "git is not installed" };
		const confined = yield* Effect.tryPromise({
			try: () => confineGitDir(root),
			catch: (cause) =>
				new AuditorError({
					message: "Could not inspect the git directory",
					cause,
				}),
		});
		let gitDir: Dir;
		let common: Dir;
		if ("refused" in confined) {
			const wt = yield* Effect.promise(() => resolveLinkedWorktree(root));
			if (!wt) return { unavailable: confined.refused };
			gitDir = wt.gitDir;
			common = wt.common;
		} else {
			gitDir = confined.gitDir;
			common = yield* Effect.promise(() => commonDirOf(gitDir));
		}
		const head = yield* Effect.promise(() => headCommit(gitDir, common));
		if (!head) return { commits: [] };
		const res = yield* runLog(ctx, git, common, head);
		if (res.code !== 0)
			return {
				unavailable: `git log failed: ${res.stderr.trim().split("\n")[0] ?? ""}`,
			};
		return { commits: parseGitLog(res.stdout) };
	});

/** Commits per file. */
export const revisionsOf = (
	commits: ReadonlyArray<Commit>,
): ReadonlyMap<string, number> => {
	const revs = new Map<string, number>();
	for (const c of commits)
		for (const f of c.files) revs.set(f, (revs.get(f) ?? 0) + 1);
	return revs;
};

/**
 * Hotspots: the files changed most often, the top 5% of `files` by commits
 * (at least one, and only files changed more than once).
 */
export const hotspotsOf = (
	files: ReadonlyArray<string>,
	revs: ReadonlyMap<string, number>,
): Set<string> => {
	const ranked = files
		.filter((f) => (revs.get(f) ?? 0) > 1)
		.sort((a, b) => (revs.get(b) ?? 0) - (revs.get(a) ?? 0));
	const count = Math.max(1, Math.ceil(files.length * 0.05));
	return new Set(ranked.slice(0, count));
};
