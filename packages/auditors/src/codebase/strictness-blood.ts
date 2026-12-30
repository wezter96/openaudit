import type { FindingInput, Workspace } from "@openaudit/core";
import { Effect } from "effect";
import { byDepth, type FilePath, finding } from "./strictness-common";
import { baseName } from "./util";

const dirOf = (path: FilePath): string => {
	const i = path.lastIndexOf("/");
	return i === -1 ? "" : path.slice(0, i);
};

const hasConfigIn = (
	files: ReadonlySet<FilePath>,
	dir: string,
	name: string,
): boolean => files.has(dir ? `${dir}/${name}` : name);

/** Check Blood projects (`package.blood`) for `bandage.toml` or `blood-lint.json`. */
export const bloodStrictness = (
	_ws: Workspace,
	files: ReadonlyArray<FilePath>,
): Effect.Effect<FindingInput[]> =>
	Effect.sync(() => {
		const manifests = files
			.filter((f) => baseName(f) === "package.blood")
			.sort(byDepth);
		if (manifests.length === 0) return [];
		const fileSet = new Set(files);
		const findings: FindingInput[] = [];
		const hasRootConfig =
			hasConfigIn(fileSet, "", "bandage.toml") ||
			hasConfigIn(fileSet, "", "blood-lint.json");
		for (const manifest of manifests.slice(0, 10)) {
			const dir = dirOf(manifest);
			const hasLocalConfig =
				hasConfigIn(fileSet, dir, "bandage.toml") ||
				hasConfigIn(fileSet, dir, "blood-lint.json");
			if (!hasLocalConfig && !hasRootConfig) {
				findings.push(
					finding("blood-missing-lint-config", {
						title: "Blood project has no bandage.toml or blood-lint.json",
						severity: "info",
						message: `${manifest} has no sibling or root \`bandage.toml\` or \`blood-lint.json\` configuring lint, dead-code, complexity, and architecture rules.`,
						remediation:
							"Add a `bandage.toml` (via `bandage init`) or `blood-lint.json` to enable repeatable static analysis for Blood.",
						file: manifest,
						line: 1,
						confidence: "high",
						tags: ["blood"],
					}),
				);
			}
		}
		return findings;
	});
