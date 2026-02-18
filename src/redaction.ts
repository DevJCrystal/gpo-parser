/**
 * Data Redaction Module
 *
 * Strips sensitive infrastructure data from GPO analysis results
 * before saving to Appwrite. This ensures domain names, server paths,
 * SIDs, account names, and internal hostnames never leave the browser.
 */

import type { Audit, GpoSummary, Conflict, Duplicate, GpoSetting } from './parser.js';

export interface RedactedAudit {
	total: number;
	emptyCount: number;
	disabledCount: number;
	unlinkedCount: number;
	conflictCount: number;
	duplicateCount: number;
	emptyGpoNames: string[];
	disabledGpoNames: string[];
	unlinkedGpoNames: string[];
	conflicts: RedactedConflict[];
	duplicates: RedactedDuplicate[];
	gpoSummaries: RedactedGpoSummary[];
}

export interface RedactedConflictEntry {
	gpoName: string;
	value: string;
	detail: string;
	linkPath: string;
	enforced: boolean;
	isApplied: boolean;
}

export interface RedactedConflict {
	section: string;
	type: string;
	name: string;
	gpoCount: number;
	gpos: RedactedConflictEntry[];
}

export interface RedactedDuplicate {
	section: string;
	type: string;
	name: string;
	value: string;
	gpoCount: number;
	gpoNames: string[];
}

export interface RedactedSetting {
	category: string;
	type: string;
	name: string;
	value: string;
	detail: string;
}

export interface RedactedGpoSummary {
	name: string;
	created: string;
	modified: string;
	links: string[];
	computerEnabled: boolean;
	userEnabled: boolean;
	isEmpty: boolean;
	categories: string[];
	settingCount: number;
	settings: RedactedSetting[];
	explanation: string;
}

// ─── Sensitive data patterns ────────────────────────────────────────────────

/** UNC paths: \\server\share\..., \\10.0.0.1\... */
const UNC_RE = /\\\\[a-zA-Z0-9._-]+(?:\\[^\s\\,;]+)*/g;

/** Fully qualified domain names: host.example.com */
const FQDN_RE = /\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+){2,}\b/g;

/** Windows SIDs: S-1-5-21-... */
const SID_RE = /S-1-\d+-\d+(?:-\d+)*/g;

/** File paths with drive letters: C:\Users\... */
const FILE_PATH_RE = /[A-Za-z]:\\(?:[^\s\\,;]+\\?)*/g;

/** IPv4 addresses */
const IPV4_RE = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;

/** Email addresses */
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;

/**
 * Redact sensitive patterns from a string.
 * Returns the string with infrastructure details replaced by [REDACTED].
 */
export function redactString(input: string, domainPatterns?: RegExp[]): string {
	let result = input
		.replace(UNC_RE, '[REDACTED-PATH]')
		.replace(FILE_PATH_RE, '[REDACTED-PATH]')
		.replace(SID_RE, '[REDACTED-SID]')
		.replace(FQDN_RE, '[REDACTED-HOST]')
		.replace(IPV4_RE, '[REDACTED-IP]')
		.replace(EMAIL_RE, '[REDACTED-EMAIL]');

	// Apply domain-specific patterns (DOMAIN\user, DOMAIN.TLD, DOMAIN.TLD/path)
	if (domainPatterns) {
		for (const re of domainPatterns) {
			result = result.replace(re, '[REDACTED-DOMAIN]');
		}
	}

	return result;
}

/**
 * Redact a setting's value and detail fields, keeping name + type intact.
 */
function redactSetting(s: GpoSetting, dp: RegExp[]): { name: string; value: string; detail: string } {
	return {
		name: redactString(s.name, dp),
		value: redactString(s.value, dp),
		detail: redactString(s.detail, dp)
	};
}

/**
 * Build RegExps that match domain-specific identifiers.
 * Order matters — more specific patterns must come first so they match
 * before the bare‑NetBIOS pattern replaces part of a compound token.
 *
 * Pattern order per domain:
 *   1. LDAP distinguished names    OU=X,DC=ARRLHQ,DC=ORG
 *   2. DOMAIN\account              ARRLHQ\webaa, ARRLHQ\FPNW Service Account
 *   3. DOMAIN.TLD/path             ARRLHQ.ORG/Domain Controllers
 *   4. Bare NetBIOS word           ARRLHQ (catches leftovers)
 */
function buildDomainPatterns(audit: Audit): RegExp[] {
	const domains = new Set<string>();

	// Primary: parsed domain field on each GPO
	for (const g of audit.gpoSummaries) {
		if (g.domain) domains.add(g.domain.toUpperCase());
	}

	// Fallback: extract domain from link paths (e.g. "ARRLHQ.ORG/Domain Controllers")
	// This ensures we build patterns even if the XML Domain element was missing.
	for (const g of audit.gpoSummaries) {
		for (const link of g.links) {
			const m = link.match(/^([a-zA-Z0-9-]+\.[a-zA-Z]{2,})/);
			if (m) domains.add(m[1].toUpperCase());
		}
	}

	const patterns: RegExp[] = [];
	for (const fqdn of domains) {
		const parts = fqdn.split('.');
		const netbios = parts[0]; // e.g. "ARRLHQ" from "ARRLHQ.ORG"

		// 1. LDAP distinguished names — OU=Dept,DC=ARRLHQ,DC=ORG
		//    Allow optional whitespace after commas (some exports add spaces)
		const dcPart = parts.map((p) => 'DC=' + escapeRegex(p)).join(',\\s*');
		patterns.push(new RegExp('(?:(?:OU|CN)=[^,]+,\\s*)*' + dcPart, 'gi'));

		// 2. DOMAIN\account — uses [^,;\r\n]+ to catch $, #, spaces in
		//    service accounts and group names (e.g. "FPNW Service Account")
		patterns.push(new RegExp(escapeRegex(netbios) + '\\\\[^,;\\r\\n]+', 'gi'));

		// 3. DOMAIN.TLD/path — e.g. ARRLHQ.ORG/Domain Controllers
		//    Use [^,;\r\n] instead of [^\s,;] to allow spaces in OU names
		patterns.push(new RegExp(escapeRegex(fqdn) + '(?:/[^,;\\r\\n]*)?', 'gi'));

		// 4. Bare NetBIOS + optional $SERVICE$INSTANCE suffixes
		//    Catches ARRLHQ, ARRLHQ$, ARRLHQ$SINCLAIR$MSSQLSERVER etc.
		if (netbios.length >= 3) {
			patterns.push(new RegExp('\\b' + escapeRegex(netbios) + '(?:\\$[a-zA-Z0-9#_]*)*', 'gi'));
		}
	}

	return patterns;
}

function escapeRegex(s: string): string {
	return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Create a redacted version of the full audit suitable for server storage.
 * GPO names are kept (they're user-created labels, not infrastructure data).
 * All paths, SIDs, domain names, IPs, and email addresses are stripped.
 */
export function redactAudit(audit: Audit): RedactedAudit {
	const dp = buildDomainPatterns(audit);

	return {
		total: audit.total,
		emptyCount: audit.emptyGpos.length,
		disabledCount: audit.disabledGpos.length,
		unlinkedCount: audit.unlinkedGpos.length,
		conflictCount: audit.conflicts.length,
		duplicateCount: audit.duplicates.length,
		emptyGpoNames: audit.emptyGpos.map((g) => g.name),
		disabledGpoNames: audit.disabledGpos.map((g) => g.name),
		unlinkedGpoNames: audit.unlinkedGpos.map((g) => g.name),
		conflicts: audit.conflicts.map((c) => redactConflict(c, dp)),
		duplicates: audit.duplicates.map((d) => redactDuplicate(d, dp)),
		gpoSummaries: audit.gpoSummaries.map((s) => redactSummary(s, dp))
	};
}

function redactConflict(c: Conflict, dp: RegExp[]): RedactedConflict {
	return {
		section: c.section,
		type: c.type,
		name: redactString(c.name, dp),
		gpoCount: c.gpos.length,
		gpos: c.gpos.map((e) => ({
			gpoName: e.gpoName,
			value: redactString(e.value, dp),
			detail: redactString(e.detail, dp),
			linkPath: redactString(e.linkPath, dp),
			enforced: e.enforced,
			isApplied: e.isApplied
		}))
	};
}

function redactDuplicate(d: Duplicate, dp: RegExp[]): RedactedDuplicate {
	return {
		section: d.section,
		type: d.type,
		name: redactString(d.name, dp),
		value: redactString(d.value, dp),
		gpoCount: d.gpoNames.length,
		gpoNames: d.gpoNames
	};
}

function redactSummary(s: GpoSummary, dp: RegExp[]): RedactedGpoSummary {
	return {
		name: s.name,
		created: s.created,
		modified: s.modified,
		links: s.links.map((l) => redactString(l, dp)),
		computerEnabled: s.computerEnabled,
		userEnabled: s.userEnabled,
		isEmpty: s.isEmpty,
		categories: s.categories,
		settingCount: s.settingCount,
		settings: s.settings.map((st) => ({
			category: st.category,
			type: st.type,
			name: redactString(st.name, dp),
			value: redactString(st.value, dp),
			detail: redactString(st.detail, dp)
		})),
		explanation: redactString(s.explanation, dp)
	};
}
