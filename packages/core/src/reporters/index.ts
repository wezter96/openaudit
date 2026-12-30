import type { Report } from "../model";
import { toCsv } from "./csv";
import { toHtml } from "./html";
import { toJson } from "./json";
import { toMarkdown } from "./markdown";
import { toSarif } from "./sarif";
import type { SuppressionSummary } from "./shared";
import { toTerminal } from "./terminal";

export { CSV_COLUMNS, csvCell, toCsv } from "./csv";
export {
	type HostedFile,
	type HtmlOptions,
	toHostedHtml,
	toHtml,
} from "./html";
export { canonicalize, type JsonOptions, toJson } from "./json";
export { type MarkdownOptions, toAiPrompt, toMarkdown } from "./markdown";
export { type SarifOptions, toSarif, toSarifLog } from "./sarif";
export { jsonSchemaOf, reportJsonSchema } from "./schema";
export {
	baseName,
	escapeHtml,
	formatDuration,
	formatLocation,
	hasSuppressionNotice,
	type SuppressionSummary,
	sanitizeText,
	sortedFindings,
	suppressedTotal,
	suppressionDetails,
	suppressionLine,
	targetLabel,
} from "./shared";
export { colorEnabled, type TerminalOptions, toTerminal } from "./terminal";

export const REPORT_FORMATS = [
	"terminal",
	"json",
	"sarif",
	"markdown",
	"html",
	"csv",
] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

/** File extension used when writing `openaudit-report.<ext>`. */
export const FORMAT_EXTENSIONS: Record<ReportFormat, string> = {
	terminal: "txt",
	json: "json",
	sarif: "sarif",
	markdown: "md",
	html: "html",
	csv: "csv",
};

const REPORT_FORMAT_SET: ReadonlySet<string> = new Set(REPORT_FORMATS);

export const isReportFormat = (value: string): value is ReportFormat =>
	REPORT_FORMAT_SET.has(value);

/** Renders a report in any format with default options. */
export const renderReport = (
	report: Report,
	format: ReportFormat,
	options: {
		readonly color?: boolean;
		readonly verbose?: boolean;
		readonly suppressed?: ReadonlyArray<SuppressionSummary>;
	} = {},
): string => {
	switch (format) {
		case "json":
			return toJson(report);
		case "sarif":
			return toSarif(report);
		case "markdown":
			return toMarkdown(report, { suppressed: options.suppressed });
		case "html":
			return toHtml(report, { suppressed: options.suppressed });
		case "csv":
			return toCsv(report);
		case "terminal":
			return toTerminal(report, options);
	}
};
