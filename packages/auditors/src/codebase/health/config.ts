import type { JsonValue } from "@openaudit/core";
import { isRecord } from "../util";
import {
	DEFAULT_THRESHOLDS,
	type RuleName,
	type RuleSet,
	type Thresholds,
} from "./rules";

/**
 * Reads `.codescene/code-health-rules.json`, so a project that tunes its
 * Code Health rules for CodeScene gets the same rules here: per glob, rule
 * weights (0 switches a rule off) and threshold overrides. The first rule
 * set whose `matching_content_path` matches a file applies to it.
 */
export const RULES_FILE = ".codescene/code-health-rules.json";

export interface MatchedRuleSet extends RuleSet {
	readonly glob: string;
}

const numberEntries = (list: unknown, key: "value" | "weight") =>
	(Array.isArray(list) ? list : []).flatMap((item) => {
		if (!isRecord(item)) return [];
		const name = item.name;
		const value = item[key];
		if (typeof name !== "string") return [];
		return typeof value === "number" ? [[name, value] as const] : [];
	});

const thresholdsOf = (list: JsonValue | undefined): Thresholds => {
	const byName = new Map(numberEntries(list, "value"));
	const pick = (key: keyof Thresholds): number =>
		byName.get(key) ?? DEFAULT_THRESHOLDS[key];
	return {
		function_cyclomatic_complexity_warning: pick(
			"function_cyclomatic_complexity_warning",
		),
		function_lines_of_code_warning: pick("function_lines_of_code_warning"),
		function_max_arguments: pick("function_max_arguments"),
		constructor_max_arguments: pick("constructor_max_arguments"),
		function_nesting_depth_warning: pick("function_nesting_depth_warning"),
		function_bumpy_road_bumps_for_warning: pick(
			"function_bumpy_road_bumps_for_warning",
		),
		function_complex_conditional_branches_warning: pick(
			"function_complex_conditional_branches_warning",
		),
		file_mean_cyclomatic_complexity_warning: pick(
			"file_mean_cyclomatic_complexity_warning",
		),
		file_lines_of_code_for_warning: pick("file_lines_of_code_for_warning"),
		file_lines_of_code_for_alert: pick("file_lines_of_code_for_alert"),
		file_primitive_obsession_percentage_for_warning: pick(
			"file_primitive_obsession_percentage_for_warning",
		),
		file_string_arguments_percentage_for_warning: pick(
			"file_string_arguments_percentage_for_warning",
		),
		file_median_function_lines_of_code_warning: pick(
			"file_median_function_lines_of_code_warning",
		),
		function_duplication_min_lines_of_code_for_check: pick(
			"function_duplication_min_lines_of_code_for_check",
		),
		function_duplication_min_similarity_percentage: pick(
			"function_duplication_min_similarity_percentage",
		),
	};
};

const ruleSetOf = (raw: JsonValue | undefined): MatchedRuleSet | undefined => {
	if (!isRecord(raw)) return undefined;
	const glob = raw.matching_content_path;
	if (typeof glob !== "string") return undefined;
	const weights: Partial<Record<RuleName, number>> = {};
	for (const [name, weight] of numberEntries(raw.rules, "weight"))
		weights[name as RuleName] = Math.max(0, weight);
	return { glob, weights, thresholds: thresholdsOf(raw.thresholds) };
};

/** The rule sets in a rules file, in order. Malformed parts are ignored. */
export const parseRulesFile = (json: unknown): MatchedRuleSet[] => {
	if (!isRecord(json) || !Array.isArray(json.rule_sets)) return [];
	return json.rule_sets.flatMap((raw) => ruleSetOf(raw) ?? []);
};

export const DEFAULT_RULES: RuleSet = {
	thresholds: DEFAULT_THRESHOLDS,
	weights: {},
};

/** The rules for one file: the first matching set, else the defaults. */
export const rulesFor = (
	path: string,
	sets: ReadonlyArray<MatchedRuleSet>,
): RuleSet =>
	sets.find((s) => new Bun.Glob(s.glob).match(path)) ?? DEFAULT_RULES;
