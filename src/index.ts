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
} from './parser.js';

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
} from './parser.js';

// ─── Redaction ──────────────────────────────────────────────────────────────
export {
	redactString,
	redactAudit,
} from './redaction.js';

export type {
	RedactedAudit,
	RedactedConflict,
	RedactedConflictEntry,
	RedactedDuplicate,
	RedactedSetting,
	RedactedGpoSummary,
} from './redaction.js';

// ─── Compliance ─────────────────────────────────────────────────────────────
export {
	evaluateCompliance,
	CATEGORY_ORDER,
} from './compliance.js';

export type {
	ComplianceRule,
	ComplianceResult,
	ComplianceSummary,
} from './compliance.js';
