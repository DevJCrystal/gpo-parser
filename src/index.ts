/**
 * @gpoaudit/parser — Open-source GPO XML analysis engine
 *
 * Parse Microsoft Group Policy XML exports and analyze them for
 * conflicts, duplicates, empty/disabled/unlinked GPOs, and
 * CIS Benchmark compliance.
 *
 * All processing is stateless, pure TypeScript, zero dependencies.
 *
 * @see https://github.com/gpoaudit/parser
 * @see https://gpoaudit.com
 * @license MIT
 */

// ─── Parser ─────────────────────────────────────────────────────────────────
export {
	parseGpoXml,
	parseGpoXmlBytes,
	analyzeGpos,
} from './parser';

export type {
	Gpo,
	GpoSetting,
	GpoLink,
	GpoSection,
	Audit,
	Conflict,
	ConflictEntry,
	Duplicate,
	GpoSummary,
} from './parser';

// ─── Redaction ──────────────────────────────────────────────────────────────
export {
	redactString,
	redactAudit,
} from './redaction';

export type {
	RedactedAudit,
	RedactedConflict,
	RedactedConflictEntry,
	RedactedDuplicate,
	RedactedSetting,
	RedactedGpoSummary,
} from './redaction';

// ─── Compliance ─────────────────────────────────────────────────────────────
export {
	evaluateCompliance,
	CATEGORY_ORDER,
} from './compliance';

export type {
	ComplianceRule,
	ComplianceResult,
	ComplianceSummary,
} from './compliance';
