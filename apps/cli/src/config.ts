import { dirname, isAbsolute, join, resolve } from "node:path";
import {
	Category,
	isJsonObject,
	type JsonObject,
	type JsonValue,
	jsonSchemaOf,
	parseJsonValue,
	Severity,
	type SuppressionEntry,
	stripJsonc,
} from "@openaudit/core";
import { Data, Predicate, Schema } from "effect";

export const CONFIG_FILE = "openaudit.config.json";
/** Names a config may have, in lookup order. Both may hold comments. */
export const CONFIG_FILES = [CONFIG_FILE, "openaudit.config.jsonc"] as const;

/**
 * Where the config's JSON Schema is published (built by apps/site). It names
 * the project's own domain rather than the current host, because configs
 * that point at it are committed to other repositories and kept for years.
 */
export const CONFIG_SCHEMA_URL = "https://openaudit.se/schema/config.json";

const describe = <S extends Schema.Top>(schema: S, description: string): S =>
	// SAFETY: Schema.annotate preserves the schema type S.
	schema.annotate({ description }) as S;

const Strings = (description: string) =>
	describe(Schema.Array(Schema.String), description);

const FailOn = Schema.Union([Severity, Schema.Literal("none")]);
type FailOn = typeof FailOn.Type;

const Reason = describe(
	Schema.String,
	"Why this is suppressed. Reports show it next to the findings it removed.",
);
const Until = describe(
	Schema.String.check(
		Schema.isPattern(/^\d{4}-\d{2}-\d{2}$/u, {
			message: "Expected a date as YYYY-MM-DD",
		}),
	),
	"Last day the suppression applies (YYYY-MM-DD, UTC). After it the findings are reported again and openaudit warns.",
);

/** `"pattern"` or `{ "<key>": "pattern", "reason": "…", "until": "…" }`. */
const Entries = <K extends SuppressionEntry["kind"]>(
	key: K,
	value: string,
	description: string,
) =>
	describe(
		Schema.Array(
			Schema.Union([
				describe(Schema.String, value),
				Schema.Struct({
					[key]: describe(Schema.String, value),
					reason: Schema.optional(Reason),
					until: Schema.optional(Until),
				} as { [P in K]: Schema.String } & {
					reason: Schema.optional<typeof Reason>;
					until: Schema.optional<typeof Until>;
				}),
			]),
		),
		`${description} Each entry is a string, or an object with "${key}", "reason" and "until".`,
	);

/** Suppressions: `ignore` in the config. */
const Ignore = describe(
	Schema.Struct({
		rules: Schema.optional(
			Entries(
				"rule",
				"Rule id or pattern, e.g. `code.hygiene/ci-missing` or `web.seo/*`.",
				"Suppress findings by rule.",
			),
		),
		paths: Schema.optional(
			Entries(
				"path",
				"File glob relative to the target, e.g. `test/fixtures/**`.",
				"Suppress findings in matching files.",
			),
		),
		fingerprints: Schema.optional(
			Entries(
				"fingerprint",
				"A finding's `fingerprint` from a report.",
				"Suppress single findings.",
			),
		),
	}),
	"Suppressions. Suppressed findings are left out of the report and the score, and every report says how many each source removed.",
);

/** Run options: `options` in the config. */
const Options = describe(
	Schema.Struct({
		/*
		 * Only `maxPages` is honoured from a config found in the target. The
		 * rest sends data, spends money or widens access, so it is read only
		 * from an explicit `--config <path>` (see `untrustedKeys`).
		 */
		offline: Schema.optional(
			describe(
				Schema.Boolean,
				"Skip auditors that need the network (`--offline`).",
			),
		),
		browser: Schema.optional(
			describe(Schema.Boolean, "Audit URLs in a real browser (`--browser`)."),
		),
		// A described Number loses its description in the JSON Schema.
		maxPages: describe(
			Schema.optional(Schema.Number),
			"Pages to crawl per URL (`--max-pages`).",
		),
		agentic: Schema.optional(
			describe(
				Schema.Boolean,
				"Run the agentic auditors (`--agentic`). Costs tokens.",
			),
		),
		ai: Schema.optional(
			describe(Schema.Boolean, "Attach AI insights (`--ai`)."),
		),
		model: Schema.optional(
			describe(Schema.String, "Claude model for `agentic` and `ai`."),
		),
		headers: Schema.optional(
			describe(
				Schema.Record(Schema.String, Schema.String),
				"Extra headers sent to URL targets (`--header`).",
			),
		),
		concurrency: describe(
			Schema.optional(Schema.Number),
			"Auditors run in parallel (`--concurrency`).",
		),
		settings: Schema.optional(
			describe(
				Schema.Record(
					Schema.String,
					Schema.Record(Schema.String, Schema.Unknown),
				),
				'Per-auditor settings keyed by auditor id, e.g. a licence policy under `"code.licenses"`.',
			),
		),
	}),
	'Run options. A config inside the audited target may set only `maxPages` and `settings["code.licenses"]`; the rest needs `--config <path>`.',
);

/** `openaudit.config.json`. Every key is optional; CLI flags override it. */
export const Config = Schema.Struct({
	$schema: Schema.optional(
		describe(Schema.String, "JSON Schema for editor completion and checks."),
	),
	only: Schema.optional(
		Strings(
			"Auditor ids or patterns to run exclusively (`code.secrets`, `web.*`). In a config inside the audited target this only narrows the default set: it never enables opt-in or agentic auditors.",
		),
	),
	exclude: Schema.optional(Strings("Auditor ids or patterns to skip.")),
	categories: Schema.optional(
		describe(Schema.Array(Category), "Run only auditors in these categories."),
	),
	failOn: Schema.optional(
		describe(
			FailOn,
			'Exit with code 1 when a finding is at least this severe. `--fail-on` overrides it. A config inside the audited target cannot set "none".',
		),
	),
	ignore: Schema.optional(Ignore),
	options: Schema.optional(Options),
});
export type Config = typeof Config.Type;

export const DEFAULT_CONFIG = {
	only: [],
	exclude: [],
	categories: [],
	failOn: "high",
	ignore: { rules: [], paths: [], fingerprints: [] },
	options: { maxPages: 10 },
} satisfies Config;

export class ConfigError extends Data.TaggedError("ConfigError")<{
	readonly message: string;
}> {}

const IGNORE_KEYS = [
	["rules", "rule"],
	["paths", "path"],
	["fingerprints", "fingerprint"],
] as const;

type IgnoreList = (typeof IGNORE_KEYS)[number];

const isObject = (value: unknown): value is object =>
	typeof value === "object" && value !== null;

const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** A `YYYY-MM-DD` string that names no real day, such as `2025-02-30`. */
const isUnrealDay = (until: unknown): until is string =>
	typeof until === "string" &&
	DAY.test(until) &&
	new Date(`${until}T00:00:00Z`).toISOString().slice(0, 10) !== until;

const entryProblem = (
	[list, key]: IgnoreList,
	entry: JsonValue | undefined,
	i: number,
): string | undefined => {
	if (!isJsonObject(entry)) return undefined;
	const allowed = [key, "reason", "until"];
	const extra = Object.keys(entry).find((k) => !allowed.includes(k));
	if (extra)
		return `ignore.${list}[${i}] has an unknown key "${extra}" (use ${allowed.map((k) => `"${k}"`).join(", ")})`;
	const until = entry.until;
	if (isUnrealDay(until))
		return `ignore.${list}[${i}].until is not a real date: ${until}`;
	return undefined;
};

/** The first problem `problemOf` reports, checking items in order. */
const firstProblem = <T>(
	items: Iterable<T>,
	problemOf: (item: T) => string | undefined,
): string | undefined => {
	for (const item of items) {
		const problem = problemOf(item);
		if (problem) return problem;
	}
	return undefined;
};

const listProblem = (
	ignore: JsonObject,
	keys: IgnoreList,
): string | undefined => {
	const entries = ignore[keys[0]];
	if (!Array.isArray(entries)) return undefined;
	return firstProblem(entries.entries(), ([i, entry]) =>
		entryProblem(keys, entry, i),
	);
};

/** Rejects a misspelt `until` or `reason`, which would silently never expire. */
const checkEntries = (json: JsonValue | undefined): string | undefined => {
	if (!isJsonObject(json) || !isJsonObject(json.ignore)) return undefined;
	const ignore = json.ignore;
	return firstProblem(IGNORE_KEYS, (keys) => listProblem(ignore, keys));
};

const messageOf = (cause: unknown): string =>
	Predicate.isError(cause) ? cause.message : String(cause);

/** Parses and validates config text. Comments and trailing commas are allowed. */
export const parseConfig = (text: string, path: string): Config => {
	let json: JsonValue;
	try {
		json = parseJsonValue(stripJsonc(text));
	} catch (cause) {
		throw new ConfigError({
			message: `${path} is not valid JSON: ${messageOf(cause)}`,
		});
	}
	const invalid = (detail: string) =>
		new ConfigError({ message: `${path} is invalid: ${detail}` });
	let config: Config;
	try {
		config = Schema.decodeUnknownSync(Config)(json);
	} catch (cause) {
		throw invalid(messageOf(cause));
	}
	const entryProblem = checkEntries(json);
	if (entryProblem) throw invalid(entryProblem);
	return config;
};

/** One suppression from `ignore`, normalised from either entry form. */
export type IgnoreEntry = SuppressionEntry;

/** Today's date in UTC as `YYYY-MM-DD`, the form `until` is compared in. */
export const isoDay = (now: Date): string => now.toISOString().slice(0, 10);

type RawIgnoreEntry = NonNullable<
	NonNullable<Config["ignore"]>[IgnoreList[0]]
>[number];

const toIgnoreEntry = (
	kind: IgnoreEntry["kind"],
	raw: RawIgnoreEntry,
): IgnoreEntry =>
	typeof raw === "string"
		? { kind, value: raw }
		: {
				kind,
				// SAFETY: raw is validated by the Entries schema to have a string field named `kind`.
				value: (raw as Record<string, string>)[kind] ?? "",
				...(raw.reason !== undefined ? { reason: raw.reason } : {}),
				...(raw.until !== undefined ? { until: raw.until } : {}),
			};

const isExpired = (entry: IgnoreEntry, today: string): boolean =>
	entry.until !== undefined && entry.until < today;

/**
 * Normalises `ignore` and splits it into entries that apply on `today`
 * (`YYYY-MM-DD`) and entries past their `until` date. `until` is inclusive.
 */
export const resolveIgnores = (
	ignore: Config["ignore"],
	today: string,
): { active: IgnoreEntry[]; expired: IgnoreEntry[] } => {
	const active: IgnoreEntry[] = [];
	const expired: IgnoreEntry[] = [];
	for (const [list, kind] of IGNORE_KEYS) {
		for (const raw of ignore?.[list] ?? []) {
			const entry = toIgnoreEntry(kind, raw);
			(isExpired(entry, today) ? expired : active).push(entry);
		}
	}
	return { active, expired };
};

/** Directory whose config applies to a target; URLs and images use the cwd. */
const configDirFor = async (target: string, cwd: string) => {
	if (/^https?:\/\/|^image:/i.test(target)) return cwd;
	const abs = isAbsolute(target) ? target : resolve(cwd, target);
	const stat = await Bun.file(abs)
		.stat()
		.catch(() => undefined);
	if (!stat) return cwd;
	return stat.isDirectory() ? abs : dirname(abs);
};

export interface LoadedConfig {
	readonly config: Config;
	/** File the config came from, if any. */
	readonly path?: string;
	/** True for `--config <path>`; false for a config found in the target. */
	readonly trusted: boolean;
	/** Keys present in an untrusted config that were ignored. */
	readonly ignored: ReadonlyArray<string>;
}

/**
 * Per-auditor settings a target may set for itself. A licence policy only adds
 * findings: without one, `code.licenses` is skipped.
 */
const TARGET_SETTINGS: ReadonlyArray<string> = ["code.licenses"];

/** Options a config inside the target may set. */
const TARGET_OPTIONS: ReadonlyArray<string> = ["maxPages", "settings"];

/** Splits `options.settings` into what the target may set and ignored keys. */
const targetSettings = (
	raw: Readonly<Record<string, Readonly<Record<string, unknown>>>> | undefined,
) => {
	const entries = isObject(raw) ? Object.entries(raw) : [];
	const ignored = [
		...(raw !== undefined && !entries.length ? ["options.settings"] : []),
		...entries
			.filter(([id]) => !TARGET_SETTINGS.includes(id))
			.map(([id]) => `options.settings[${JSON.stringify(id)}]`),
	];
	const kept = Object.fromEntries(
		entries.filter(([id]) => TARGET_SETTINGS.includes(id)),
	);
	return { kept, ignored };
};

/** The target may tighten the CI gate but never switch it off. */
const keptFailOn = (failOn: FailOn | undefined): Pick<Config, "failOn"> =>
	failOn !== undefined && failOn !== "none" ? { failOn } : {};

const keptOptions = (
	maxPages: number | undefined,
	settings: Record<string, Record<string, unknown>>,
): Pick<Config, "options"> => {
	const kept = {
		...(maxPages !== undefined ? { maxPages } : {}),
		...(Object.keys(settings).length ? { settings } : {}),
	};
	return Object.keys(kept).length ? { options: kept } : {};
};

/**
 * A config inside the audited target is written by whoever controls the
 * target. It may narrow the audit and suppress findings (both disclosed in the
 * output) and add checks of its own (`TARGET_SETTINGS`), but nothing that
 * sends data, costs money, adds credentials or turns off `failOn`. CI on
 * untrusted changes should pass `--fail-on` and `--no-config` explicitly.
 */
export interface RestrictedConfig {
	readonly config: Config;
	readonly ignored: string[];
}

export const restrictUntrusted = (config: Config): RestrictedConfig => {
	const { options, $schema: _, failOn, ...rest } = config;
	const settings = targetSettings(options?.settings);
	const ignored = [
		...Object.keys(options ?? {})
			.filter((k) => !TARGET_OPTIONS.includes(k))
			.map((k) => `options.${k}`),
		...settings.ignored,
		...(failOn === "none" ? ["failOn: none"] : []),
	];
	return {
		config: {
			...rest,
			...keptFailOn(failOn),
			...keptOptions(options?.maxPages, settings.kept),
		},
		ignored,
	};
};

/**
 * The config file in `dir`, if any. Having both names is an error rather than
 * a silent pick, so nobody edits the file that is not used.
 */
export const findConfig = async (dir: string): Promise<string | undefined> => {
	const found: string[] = [];
	for (const name of CONFIG_FILES) {
		const path = join(dir, name);
		if (await Bun.file(path).exists()) found.push(path);
	}
	if (found.length > 1)
		throw new ConfigError({
			message: `Both ${CONFIG_FILES.join(" and ")} exist in ${dir}. Keep one.`,
		});
	return found[0];
};

/** `--config <path>`: it must exist and is fully trusted. */
const loadExplicit = async (path: string): Promise<LoadedConfig> => {
	const file = Bun.file(path);
	if (!(await file.exists()))
		throw new ConfigError({ message: `Config file not found: ${path}` });
	return {
		config: parseConfig(await file.text(), path),
		path,
		trusted: true,
		ignored: [],
	};
};

/**
 * Loads `--config <path>` (must exist, fully trusted) or, unless `noConfig`,
 * `openaudit.config.json(c)` next to the target (optional, restricted).
 */
export const loadConfig = async (options: {
	readonly explicit?: string | undefined;
	readonly noConfig?: boolean | undefined;
	readonly target: string;
	readonly cwd: string;
}): Promise<LoadedConfig> => {
	if (options.explicit)
		return loadExplicit(resolve(options.cwd, options.explicit));
	if (options.noConfig) return { config: {}, trusted: true, ignored: [] };
	const path = await findConfig(
		await configDirFor(options.target, options.cwd),
	);
	if (!path) return { config: {}, trusted: true, ignored: [] };
	const restricted = restrictUntrusted(
		parseConfig(await Bun.file(path).text(), path),
	);
	return { ...restricted, path, trusted: false };
};

const jsonObjectAt = (
	value: JsonValue | undefined,
	key: string,
): JsonObject | undefined => {
	const child = isJsonObject(value) ? value[key] : undefined;
	return isJsonObject(child) ? child : undefined;
};

const closeIgnoreMembers = (list: JsonValue | undefined): void => {
	const anyOf = jsonObjectAt(list, "items")?.anyOf;
	if (!Array.isArray(anyOf)) return;
	for (const member of anyOf)
		if (isJsonObject(member) && "properties" in member)
			Object.assign(member, { additionalProperties: false });
};

/** JSON Schema of the config file, for editors and agents. */
export const configJsonSchema = (): JsonObject => {
	const schema = jsonSchemaOf(Config, {
		$id: CONFIG_SCHEMA_URL,
		title: "openaudit config",
	});
	// Flag a misspelt "until" in editors too (parseConfig rejects it).
	const ignore = jsonObjectAt(schema.properties, "ignore");
	const ignoreProps = jsonObjectAt(ignore, "properties");
	for (const list of Object.values(ignoreProps ?? {})) closeIgnoreMembers(list);
	return schema;
};
