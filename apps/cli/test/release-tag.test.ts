import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Tag agreement in `check-release.ts`. The bundle proof (the built CLI prints
 * its version) is covered on the release-check branch; these cases are the
 * environment fallback that check does not run.
 */
const script = join(import.meta.dir, "..", "scripts", "check-release.ts");
const cliDir = join(import.meta.dir, "..");
const version = (
	JSON.parse(readFileSync(join(cliDir, "package.json"), "utf8")) as {
		version: string;
	}
).version;

const run = async (env: Record<string, string | undefined>) => {
	const full: Record<string, string> = { ...process.env, NO_COLOR: "1" };
	for (const [key, value] of Object.entries(env)) {
		if (value === undefined) delete full[key];
		else full[key] = value;
	}
	const proc = Bun.spawn(["bun", script], {
		cwd: cliDir,
		env: full,
		stdout: "pipe",
		stderr: "pipe",
	});
	const [stdout, stderr, code] = await Promise.all([
		new Response(proc.stdout).text(),
		new Response(proc.stderr).text(),
		proc.exited,
	]);
	return { stdout, stderr, code };
};

describe("release tag environment", () => {
	test("GITHUB_REF_NAME is the tag when RELEASE_TAG is unset", async () => {
		const { stderr, code, stdout } = await run({
			RELEASE_TAG: undefined,
			GITHUB_REF_NAME: "v9.9.9",
		});
		expect(code).toBe(1);
		expect(stderr).toContain("tag v9.9.9 != v");
		expect(stderr).toContain(version);
		expect(stdout).not.toContain("release check ok");
	});

	test("RELEASE_TAG wins over a matching GITHUB_REF_NAME", async () => {
		const { stderr, code } = await run({
			RELEASE_TAG: "v9.9.9",
			GITHUB_REF_NAME: `v${version}`,
		});
		expect(code).toBe(1);
		expect(stderr).toContain(
			`tag v9.9.9 != v${version} from apps/cli/package.json`,
		);
	});

	test("a ref that is not a version tag is not a release", async () => {
		const { stdout, stderr, code } = await run({
			RELEASE_TAG: "main",
			GITHUB_REF_NAME: "v9.9.9",
		});
		expect(code).toBe(0);
		expect(stderr).toBe("");
		expect(stdout).toContain(`release check ok: @openaudit/cli@${version}`);
	});
});
