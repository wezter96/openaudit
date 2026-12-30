import type { Auditor } from "@openaudit/core";

import { accessibility } from "./accessibility";
import { agentConfig } from "./agent-config";
import { api } from "./api";
import { dependencies } from "./dependencies";
import { dependencyHealth } from "./dependency-health";
import { eol } from "./eol";
import { gitleaks, osvScanner, semgrep, trivyFs } from "./external";
import { flawfinder } from "./flawfinder";
import { codeHealth } from "./health";
import { codeHistory } from "./history";
import { hygiene } from "./hygiene";
import { licenses } from "./licenses";
import { lintJsAuditors } from "./lint-js";
import {
	bandage,
	bloodScanner,
	clippy,
	cppcheck,
	dartAnalyze,
	detekt,
	golangciLint,
	mypy,
	phpstan,
	pmd,
	pyright,
	rubocop,
	ruff,
	shellcheck,
	sqlfluff,
	staticcheck,
	swiftlint,
} from "./lint-langs";
import { lockfiles } from "./lockfiles";
import { mcpConfig } from "./mcp-config";
import { meshPolicy } from "./mesh-policy";
import { mobsfscan } from "./mobsfscan";
import { oasdiff } from "./oasdiff";
import { performanceAuditor } from "./performance";
import { privacy as codePrivacy } from "./privacy";
import { quality } from "./quality";
import { jscpd, knip, scancode } from "./quality-tools";
import { bandit, brakeman, gosec, trufflehog } from "./sast-tools";
import { secrets } from "./secrets";
import { secretsHistory } from "./secrets-history";
import { security } from "./security";
import { sobelow } from "./sobelow";
import { spectral } from "./spectral";
import { strictness } from "./strictness";
import { supplyChainToolAuditors } from "./supply-chain-tools";
import { unicode } from "./unicode";

export const codebaseAuditors: ReadonlyArray<Auditor> = [
	hygiene,
	secrets,
	security,
	unicode,
	dependencies,
	dependencyHealth,
	eol,
	licenses,
	lockfiles,
	accessibility,
	performanceAuditor,
	quality,
	codeHealth,
	codeHistory,
	strictness,
	api,
	codePrivacy,
	agentConfig,
	mcpConfig,
	meshPolicy,
	gitleaks,
	semgrep,
	osvScanner,
	trivyFs,
	trufflehog,
	bandit,
	gosec,
	brakeman,
	sobelow,
	flawfinder,
	jscpd,
	knip,
	scancode,
	...supplyChainToolAuditors,
	...lintJsAuditors,
	ruff,
	staticcheck,
	shellcheck,
	mobsfscan,
	bandage,
	bloodScanner,
	clippy,
	mypy,
	pyright,
	golangciLint,
	phpstan,
	pmd,
	rubocop,
	sqlfluff,
	dartAnalyze,
	swiftlint,
	detekt,
	cppcheck,
	spectral,
	oasdiff,
	secretsHistory,
];
