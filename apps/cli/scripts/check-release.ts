// Fails when the versions that must agree don't: apps/cli/package.json, VERSION
// in @openaudit/core (printed by --version and written into reports) and, when
// run for a tag (RELEASE_TAG=v1.2.3 or a GITHUB_REF_NAME starting with "v").
// Then builds the npm bundle and requires `openaudit --version` to print that
// same version, with only the files the package publishes.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const cliDir = join(import.meta.dir, "..");
const root = join(cliDir, "../..");
const pkg = JSON.parse(readFileSync(join(cliDir, "package.json"), "utf8"));
const engine = readFileSync(join(root, "packages/core/src/engine.ts"), "utf8");
const coreVersion = /export const VERSION = "([^"]+)"/.exec(engine)?.[1];

const fail = (errors: string[]): never => {
	for (const e of errors) console.error(e);
	process.exit(1);
};

const errors: string[] = [];
if (coreVersion !== pkg.version)
	errors.push(
		`VERSION in packages/core/src/engine.ts (${coreVersion}) != apps/cli/package.json (${pkg.version})`,
	);
const tag = process.env.RELEASE_TAG ?? process.env.GITHUB_REF_NAME ?? "";
if (/^v\d/.test(tag) && tag !== `v${pkg.version}`)
	errors.push(`tag ${tag} != v${pkg.version} from apps/cli/package.json`);
if (pkg.private) errors.push("apps/cli/package.json is marked private");
if (errors.length > 0) fail(errors);

const build = spawnSync("bun", ["scripts/build.ts"], {
	cwd: cliDir,
	stdio: "inherit",
});
if (build.status !== 0) process.exit(build.status ?? 1);

const printed = spawnSync("bun", ["dist/cli.js", "--version"], {
	cwd: cliDir,
	encoding: "utf8",
	env: { ...process.env, NO_COLOR: "1" },
});
const got = (printed.stdout ?? "").trim();
const expected = `openaudit v${pkg.version}`;
if (printed.status !== 0 || got !== expected)
	fail(
		[
			`built CLI reported ${JSON.stringify(got)}, expected ${expected}`,
			(printed.stderr ?? "").trim(),
		].filter((line) => line.length > 0),
	);

const names = (dir: string) =>
	readdirSync(join(cliDir, dir))
		.filter((name) => !name.startsWith("."))
		.sort();
const distFiles = names("dist");
const binFiles = names("bin");
if (distFiles.join() !== "cli.js" || binFiles.join() !== "openaudit.js")
	fail([
		`publishable bundle must be dist/cli.js and bin/openaudit.js, found dist=[${distFiles}] bin=[${binFiles}]`,
	]);
for (const file of ["LICENSE", "README.md"]) {
	if (!existsSync(join(cliDir, file)))
		fail([`apps/cli/${file} is missing from the published package`]);
}

console.log(`release check ok: ${pkg.name}@${pkg.version}`);
