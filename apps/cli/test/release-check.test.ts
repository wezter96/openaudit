import { describe, expect, test } from "bun:test";
import { join } from "node:path";

const script = join(import.meta.dir, "..", "scripts", "check-release.ts");
const cliDir = join(import.meta.dir, "..");

const run = async (tag?: string) => {
	// An empty tag is not a release. `??` only skips null and undefined, so
	// this overrides a tag inherited from the environment.
	const env = {
		...process.env,
		NO_COLOR: "1",
		RELEASE_TAG: tag ?? "",
		GITHUB_REF_NAME: "",
	};
	const proc = Bun.spawn(["bun", script], {
		cwd: cliDir,
		env,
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

describe("release check", () => {
	test("a release tag must match the package version", async () => {
		const { stderr, code } = await run("v9.9.9");
		expect(code).toBe(1);
		expect(stderr).toContain("tag v9.9.9 != v");
		expect(stderr).toContain("apps/cli/package.json");
		expect(stderr).not.toContain("built ");
	});

	test("the built bundle prints the package version", async () => {
		const { stdout, stderr, code } = await run();
		expect(stderr).toBe("");
		expect(code).toBe(0);
		expect(stdout).toContain("release check ok: @openaudit/cli@");
	});
});
