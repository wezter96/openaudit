import {
	CATEGORIES,
	type Category,
	isReportFormat,
	type ReportFormat,
	SEVERITIES,
	type Severity,
} from "@openaudit/core";

import type { Config, LoadedConfig } from "./config";

export interface AuditFlags {
	readonly target: string;
	readonly format: ReadonlyArray<string>;
	readonly out?: string | undefined;
	readonly only: ReadonlyArray<string>;
	readonly exclude: ReadonlyArray<string>;
	readonly category: ReadonlyArray<string>;
	readonly failOn?: string | undefined;
	readonly offline: boolean;
	readonly browser: boolean;
	readonly maxPages?: number | undefined;
	readonly header: ReadonlyArray<string>;
	readonly agentic: boolean;
	readonly ai: boolean;
	readonly model?: string | undefined;
	readonly baseline?: string | undefined;
	/** Keep only findings in files changed since this git ref. */
	readonly diff?: string | undefined;
	readonly concurrency?: number | undefined;
	readonly json: boolean;
	readonly quiet: boolean;
	readonly verbose: boolean;
	readonly config?: string | undefined;
	/** Ignore `openaudit.config.json` in the target. */
	readonly noConfig?: boolean | undefined;
	readonly allowErrors?: boolean | undefined;
	/** Clock for `until` dates in suppressions; tests set it. */
	readonly now?: Date | undefined;
}

export class UsageError extends Error {}

/** A file path given on the command line. */
type FilePath = string;
/** One `--header` value, `Name: value`. */
type HeaderFlag = string;

/** Splits repeatable, comma-separated flag values: `-f json,sarif -f html`. */
const splitList = (values: ReadonlyArray<string>): string[] =>
	values
		.flatMap((v) => v.split(","))
		.map((v) => v.trim())
		.filter(Boolean);

/** A non-empty header name without whitespace. */
const isHeaderName = (name: string): boolean => name !== "" && !/\s/.test(name);

/** One `Name: value` header flag, as its name and value. */
const parseHeader = (raw: HeaderFlag): [string, string] => {
	const i = raw.indexOf(":");
	const name = i > 0 ? raw.slice(0, i).trim() : "";
	if (!isHeaderName(name))
		throw new UsageError(
			`Invalid --header "${raw}". Use "Name: value", e.g. --header "Cookie: session=abc".`,
		);
	return [name, raw.slice(i + 1).trim()];
};

export const parseHeaders = (
	values: ReadonlyArray<string>,
): Record<string, string> => {
	const headers: Record<string, string> = {};
	for (const raw of values) {
		const [name, value] = parseHeader(raw);
		headers[name] = value;
	}
	return headers;
};

const parseSeverity = (value: string | undefined): Severity | undefined => {
	if (value === undefined || value === "none") return undefined;
	if ((SEVERITIES as ReadonlyArray<string>).includes(value))
		return value as Severity;
	throw new UsageError(
		`Invalid --fail-on "${value}". Use one of: ${SEVERITIES.join(", ")}, none.`,
	);
};

const parseCategories = (values: ReadonlyArray<string>): Category[] => {
	for (const c of values) {
		if (!(CATEGORIES as ReadonlyArray<string>).includes(c))
			throw new UsageError(
				`Unknown category "${c}". Use: ${CATEGORIES.join(", ")}.`,
			);
	}
	return values as Category[];
};

type BaselineResults = Array<{
	findings?: Array<{ fingerprint?: unknown }>;
}>;

/** The baseline file's JSON, or a usage error when it is not JSON. */
const parseBaseline = async (
	file: ReturnType<typeof Bun.file>,
	path: FilePath,
): Promise<{ results?: BaselineResults }> => {
	try {
		return JSON.parse(await file.text());
	} catch {
		throw new UsageError(`Baseline is not valid JSON: ${path}`);
	}
};

const fingerprintsOf = (results: BaselineResults): string[] =>
	results.flatMap((r) =>
		(r.findings ?? [])
			.map((f) => f.fingerprint)
			.filter((fp): fp is string => typeof fp === "string"),
	);

/** Fingerprints of every finding in an earlier JSON report. */
export const readBaseline = async (path: FilePath): Promise<string[]> => {
	const file = Bun.file(path);
	if (!(await file.exists()))
		throw new UsageError(`Baseline not found: ${path}`);
	const report = await parseBaseline(file, path);
	if (!Array.isArray(report?.results))
		throw new UsageError(
			`Baseline is not an openaudit JSON report: ${path} (create one with --format json)`,
		);
	return fingerprintsOf(report.results);
};

/** The format names asked for, `terminal` when none. */
const requestedFormats = (flags: AuditFlags): string[] => {
	const formats = flags.json ? ["json"] : splitList(flags.format);
	return formats.length ? formats : ["terminal"];
};

/** The report formats asked for; stdout takes one, so several need `--out`. */
const parseFormats = (flags: AuditFlags): ReportFormat[] => {
	const formats = requestedFormats(flags);
	const unknown = formats.find((f) => !isReportFormat(f));
	if (unknown !== undefined)
		throw new UsageError(
			`Unknown format "${unknown}". Use: terminal, json, sarif, markdown, html, csv.`,
		);
	const unique = [...new Set(formats)] as ReportFormat[];
	if (unique.length > 1 && !flags.out)
		throw new UsageError(
			"Several formats need --out <dir>; stdout takes a single format.",
		);
	return unique;
};

/** `--only` when given, otherwise what the config may enable. */
const onlyOf = (flags: AuditFlags, fromConfig: string[]): string[] =>
	flags.only.length ? splitList(flags.only) : fromConfig;

const categoriesOf = (flags: AuditFlags, config: Config): Category[] =>
	flags.category.length
		? parseCategories(splitList(flags.category))
		: [...(config.categories ?? [])];

/**
 * Which auditors run. A config inside the target may only narrow the default
 * set; `--only` and `--config <path>` can also enable opt-in auditors.
 */
const selectionOf = (flags: AuditFlags, { config, trusted }: LoadedConfig) => {
	const configOnly = [...(config.only ?? [])];
	return {
		only: onlyOf(flags, trusted ? configOnly : []),
		narrow: trusted ? [] : configOnly,
		exclude: [...(config.exclude ?? []), ...splitList(flags.exclude)],
		categories: categoriesOf(flags, config),
	};
};

const isPositiveInteger = (n: number): boolean => Number.isInteger(n) && n >= 1;

/** Rejects a count that is set but not a positive integer. */
const checkCount = (
	value: number | undefined,
	flag: "--max-pages" | "--concurrency",
): void => {
	if (value !== undefined && !isPositiveInteger(value))
		throw new UsageError(`${flag} must be a positive integer.`);
};

/** Flags merged with the config and checked; flags win. */
export interface AuditSettings {
	readonly formats: ReadonlyArray<ReportFormat>;
	readonly selection: ReturnType<typeof selectionOf>;
	readonly failOn?: Severity | undefined;
	readonly maxPages?: number | undefined;
	readonly concurrency?: number | undefined;
}

export const auditSettings = (
	flags: AuditFlags,
	loaded: LoadedConfig,
): AuditSettings => {
	const config: Config = loaded.config;
	const opts = config.options ?? {};
	const formats = parseFormats(flags);
	const selection = selectionOf(flags, loaded);
	const failOn = parseSeverity(flags.failOn ?? config.failOn);
	const maxPages = flags.maxPages ?? opts.maxPages;
	const concurrency = flags.concurrency ?? opts.concurrency;
	checkCount(maxPages, "--max-pages");
	checkCount(concurrency, "--concurrency");
	return { formats, selection, failOn, maxPages, concurrency };
};
