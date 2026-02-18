/**
 * Compliance Mapping — CIS Benchmarks & NIST 800-53
 *
 * Evaluates parsed GPO settings against known security benchmarks.
 * Runs entirely client-side — no external API calls.
 */

import type { Audit } from './parser.js';

// ─── Types ──────────────────────────────────────────────────────────────────

export interface ComplianceRule {
	id: string;
	framework: 'CIS';
	section: string;
	title: string;
	description: string;
	severity: 'critical' | 'high' | 'medium' | 'low';
	nistMapping: string;
	match: {
		/** If set, setting.type must contain this substring */
		type?: string;
		/** Exact match against setting.name */
		name: string;
	};
	evaluate: (value: string) => boolean;
	expected: string;
}

export interface ComplianceResult {
	rule: ComplianceRule;
	status: 'pass' | 'fail' | 'not-configured';
	currentValue?: string;
	gpoName?: string;
}

export interface ComplianceSummary {
	totalRules: number;
	passed: number;
	failed: number;
	notConfigured: number;
	results: ComplianceResult[];
	scorePercent: number;
	bySeverity: Record<string, { passed: number; failed: number; notConfigured: number }>;
	byCategory: Record<string, { passed: number; failed: number; notConfigured: number; results: ComplianceResult[] }>;
}

/** Display order for compliance categories */
export const CATEGORY_ORDER = [
	'Password Policy',
	'Account Lockout',
	'Kerberos Policy',
	'Audit Policy',
	'Firewall'
];

// ─── Rules ──────────────────────────────────────────────────────────────────

const RULES: ComplianceRule[] = [
	// ═══════════════════════════════════════════════════════════
	// PASSWORD POLICY — CIS 1.1
	// ═══════════════════════════════════════════════════════════
	{
		id: 'CIS-1.1.1',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Password history >= 24',
		description: 'Enforce password history should remember at least 24 previous passwords to prevent reuse.',
		severity: 'medium',
		nistMapping: 'IA-5(1)',
		match: { name: 'PasswordHistorySize' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n >= 24; },
		expected: '>= 24 passwords'
	},
	{
		id: 'CIS-1.1.2',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Maximum password age <= 365 days',
		description: 'Maximum password age should be between 1 and 365 days to ensure periodic rotation.',
		severity: 'medium',
		nistMapping: 'IA-5(1)',
		match: { name: 'MaximumPasswordAge' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n > 0 && n <= 365; },
		expected: '1–365 days'
	},
	{
		id: 'CIS-1.1.3',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Minimum password age >= 1 day',
		description: 'Minimum password age should be at least 1 day to prevent immediate password cycling.',
		severity: 'medium',
		nistMapping: 'IA-5(1)',
		match: { name: 'MinimumPasswordAge' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n >= 1; },
		expected: '>= 1 day'
	},
	{
		id: 'CIS-1.1.4',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Minimum password length >= 14',
		description: 'Passwords should be at least 14 characters to resist brute-force attacks.',
		severity: 'high',
		nistMapping: 'IA-5(1)',
		match: { name: 'MinimumPasswordLength' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n >= 14; },
		expected: '>= 14 characters'
	},
	{
		id: 'CIS-1.1.5',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Password complexity enabled',
		description: 'Password must meet complexity requirements (uppercase, lowercase, digit, special character).',
		severity: 'high',
		nistMapping: 'IA-5(1)',
		match: { name: 'PasswordComplexity' },
		evaluate: (v) => v.toLowerCase() === 'true' || v === '1',
		expected: 'Enabled'
	},
	{
		id: 'CIS-1.1.6',
		framework: 'CIS',
		section: 'Password Policy',
		title: 'Reversible encryption disabled',
		description: 'Storing passwords with reversible encryption should be disabled — effectively stores plaintext.',
		severity: 'critical',
		nistMapping: 'IA-5(1)',
		match: { name: 'ClearTextPassword' },
		evaluate: (v) => v.toLowerCase() === 'false' || v === '0',
		expected: 'Disabled'
	},

	// ═══════════════════════════════════════════════════════════
	// ACCOUNT LOCKOUT — CIS 1.2
	// ═══════════════════════════════════════════════════════════
	{
		id: 'CIS-1.2.1',
		framework: 'CIS',
		section: 'Account Lockout',
		title: 'Account lockout duration >= 15 min',
		description: 'Locked accounts should remain locked for at least 15 minutes, or 0 for manual unlock only.',
		severity: 'medium',
		nistMapping: 'AC-7',
		match: { name: 'LockoutDuration' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && (n === 0 || n >= 15); },
		expected: '>= 15 min or 0 (manual)'
	},
	{
		id: 'CIS-1.2.2',
		framework: 'CIS',
		section: 'Account Lockout',
		title: 'Account lockout threshold 1–5 attempts',
		description: 'Account should lock after no more than 5 invalid logon attempts.',
		severity: 'high',
		nistMapping: 'AC-7',
		match: { name: 'LockoutBadCount' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n > 0 && n <= 5; },
		expected: '1–5 attempts'
	},
	{
		id: 'CIS-1.2.3',
		framework: 'CIS',
		section: 'Account Lockout',
		title: 'Reset lockout counter >= 15 min',
		description: 'Failed login attempt counter should reset after at least 15 minutes.',
		severity: 'medium',
		nistMapping: 'AC-7',
		match: { name: 'ResetLockoutCount' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n >= 15; },
		expected: '>= 15 minutes'
	},
	{
		id: 'CIS-1.2.4',
		framework: 'CIS',
		section: 'Account Lockout',
		title: 'Administrator lockout enabled',
		description: 'The built-in Administrator account should be subject to lockout to prevent brute-force attacks.',
		severity: 'high',
		nistMapping: 'AC-7',
		match: { name: 'AllowAdministratorLockout' },
		evaluate: (v) => v.toLowerCase() === 'true' || v === '1',
		expected: 'Enabled'
	},

	// ═══════════════════════════════════════════════════════════
	// KERBEROS POLICY — CIS 1.3
	// ═══════════════════════════════════════════════════════════
	{
		id: 'CIS-1.3.1',
		framework: 'CIS',
		section: 'Kerberos Policy',
		title: 'Max user ticket lifetime <= 10 hours',
		description: 'Maximum lifetime for Kerberos user tickets should be 10 hours or less.',
		severity: 'medium',
		nistMapping: 'AC-12',
		match: { name: 'MaxTicketAge' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n > 0 && n <= 10; },
		expected: '1–10 hours'
	},
	{
		id: 'CIS-1.3.2',
		framework: 'CIS',
		section: 'Kerberos Policy',
		title: 'Max service ticket lifetime <= 600 min',
		description: 'Maximum lifetime for Kerberos service tickets should be 600 minutes or less.',
		severity: 'low',
		nistMapping: 'AC-12',
		match: { name: 'MaxServiceAge' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n > 0 && n <= 600; },
		expected: '1–600 minutes'
	},
	{
		id: 'CIS-1.3.3',
		framework: 'CIS',
		section: 'Kerberos Policy',
		title: 'Max clock skew <= 5 minutes',
		description: 'Maximum tolerance for Kerberos clock synchronization should be 5 minutes or less.',
		severity: 'low',
		nistMapping: 'AU-8',
		match: { name: 'MaxClockSkew' },
		evaluate: (v) => { const n = parseInt(v); return !isNaN(n) && n <= 5; },
		expected: '<= 5 minutes'
	},

	// ═══════════════════════════════════════════════════════════
	// AUDIT POLICY — CIS 17
	// ═══════════════════════════════════════════════════════════
	{
		id: 'CIS-17.1.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit credential validation',
		description: 'Audit Credential Validation events to detect authentication attempts.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit account logon events' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.2.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit account management',
		description: 'Track user and group creation, modification, and deletion.',
		severity: 'high',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit account management' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.3.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit directory service access',
		description: 'Track Active Directory object access for privilege escalation detection.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit directory service access' },
		evaluate: (v) => v.toLowerCase().includes('success=true') || v.toLowerCase().includes('failure=true'),
		expected: 'Auditing enabled'
	},
	{
		id: 'CIS-17.5.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit logon success events',
		description: 'Track successful logon events to monitor user activity.',
		severity: 'high',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit logon events' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.5.2',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit logon failure events',
		description: 'Track failed logon attempts to detect brute-force and credential attacks.',
		severity: 'high',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit logon events' },
		evaluate: (v) => v.toLowerCase().includes('failure=true'),
		expected: 'Failure auditing enabled'
	},
	{
		id: 'CIS-17.6.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit process tracking',
		description: 'Track process creation events to detect malicious process execution.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit process tracking' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.7.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit object access',
		description: 'Track file, registry, and resource access for data exfiltration detection.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit object access' },
		evaluate: (v) => v.toLowerCase().includes('success=true') || v.toLowerCase().includes('failure=true'),
		expected: 'Auditing enabled'
	},
	{
		id: 'CIS-17.8.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit policy change',
		description: 'Track modifications to audit policies and system security settings.',
		severity: 'high',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit policy change' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.9.1',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit privilege use',
		description: 'Track sensitive privilege use to detect privilege escalation attempts.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit privilege use' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},
	{
		id: 'CIS-17.9.2',
		framework: 'CIS',
		section: 'Audit Policy',
		title: 'Audit system events',
		description: 'Track system-level changes including startup, shutdown, and security subsystem events.',
		severity: 'medium',
		nistMapping: 'AU-2',
		match: { type: 'Audit Policy', name: 'Audit system events' },
		evaluate: (v) => v.toLowerCase().includes('success=true'),
		expected: 'Success auditing enabled'
	},

	// ═══════════════════════════════════════════════════════════
	// WINDOWS FIREWALL — CIS 9
	// ═══════════════════════════════════════════════════════════
	{
		id: 'CIS-9.1.1',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Domain Profile: Firewall enabled',
		description: 'Windows Firewall should be enabled for the Domain network profile.',
		severity: 'critical',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Domain Profile' },
		evaluate: (v) => v.toLowerCase().includes('enabled: true'),
		expected: 'Firewall enabled'
	},
	{
		id: 'CIS-9.1.2',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Domain Profile: Inbound block default',
		description: 'Default inbound action should be Block for the Domain profile.',
		severity: 'high',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Domain Profile' },
		evaluate: (v) => v.toLowerCase().includes('inbound: block'),
		expected: 'Inbound: Block'
	},
	{
		id: 'CIS-9.2.1',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Private Profile: Firewall enabled',
		description: 'Windows Firewall should be enabled for the Private network profile.',
		severity: 'critical',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Private Profile' },
		evaluate: (v) => v.toLowerCase().includes('enabled: true'),
		expected: 'Firewall enabled'
	},
	{
		id: 'CIS-9.2.2',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Private Profile: Inbound block default',
		description: 'Default inbound action should be Block for the Private profile.',
		severity: 'high',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Private Profile' },
		evaluate: (v) => v.toLowerCase().includes('inbound: block'),
		expected: 'Inbound: Block'
	},
	{
		id: 'CIS-9.3.1',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Public Profile: Firewall enabled',
		description: 'Windows Firewall should be enabled for the Public network profile.',
		severity: 'critical',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Public Profile' },
		evaluate: (v) => v.toLowerCase().includes('enabled: true'),
		expected: 'Firewall enabled'
	},
	{
		id: 'CIS-9.3.2',
		framework: 'CIS',
		section: 'Firewall',
		title: 'Public Profile: Inbound block default',
		description: 'Default inbound action should be Block for the Public profile.',
		severity: 'high',
		nistMapping: 'SC-7',
		match: { type: 'Firewall Profile', name: 'Public Profile' },
		evaluate: (v) => v.toLowerCase().includes('inbound: block'),
		expected: 'Inbound: Block'
	}
];

// ─── Effective Settings ─────────────────────────────────────────────────────

interface EffectiveSetting {
	type: string;
	name: string;
	value: string;
	gpoName: string;
}

/**
 * Build a map of effective (winning) settings from audit data.
 * Uses conflict winners where applicable, otherwise takes the first occurrence.
 */
function getEffectiveSettings(audit: Audit): Map<string, EffectiveSetting> {
	const map = new Map<string, EffectiveSetting>();

	// Conflict winners take priority
	for (const conflict of audit.conflicts) {
		const winner = conflict.gpos.find((g) => g.isApplied);
		if (winner) {
			const key = `${conflict.type}|${conflict.name}`;
			map.set(key, {
				type: conflict.type,
				name: conflict.name,
				value: winner.value,
				gpoName: winner.gpoName
			});
		}
	}

	// Fill in from GPO summaries (skip if already set by conflict winner)
	for (const gpo of audit.gpoSummaries) {
		if (gpo.isEmpty) continue;
		for (const s of gpo.settings) {
			const key = `${s.type}|${s.name}`;
			if (!map.has(key)) {
				map.set(key, {
					type: s.type,
					name: s.name,
					value: s.value,
					gpoName: gpo.name
				});
			}
		}
	}

	return map;
}

// ─── Evaluation ─────────────────────────────────────────────────────────────

export function evaluateCompliance(audit: Audit): ComplianceSummary {
	const effective = getEffectiveSettings(audit);
	const results: ComplianceResult[] = [];

	for (const rule of RULES) {
		let matched = false;

		for (const [, setting] of effective) {
			const typeMatch = !rule.match.type || setting.type.includes(rule.match.type);
			const nameMatch = setting.name === rule.match.name;

			if (typeMatch && nameMatch) {
				const pass = rule.evaluate(setting.value);
				results.push({
					rule,
					status: pass ? 'pass' : 'fail',
					currentValue: setting.value,
					gpoName: setting.gpoName
				});
				matched = true;
				break;
			}
		}

		if (!matched) {
			results.push({ rule, status: 'not-configured' });
		}
	}

	const passed = results.filter((r) => r.status === 'pass').length;
	const failed = results.filter((r) => r.status === 'fail').length;
	const notConfigured = results.filter((r) => r.status === 'not-configured').length;
	const configured = passed + failed;
	const scorePercent = configured > 0 ? Math.round((passed / configured) * 100) : 0;

	const bySeverity: ComplianceSummary['bySeverity'] = {};
	const byCategory: ComplianceSummary['byCategory'] = {};

	for (const r of results) {
		// Severity aggregation
		const sev = r.rule.severity;
		if (!bySeverity[sev]) bySeverity[sev] = { passed: 0, failed: 0, notConfigured: 0 };
		if (r.status === 'pass') bySeverity[sev].passed++;
		else if (r.status === 'fail') bySeverity[sev].failed++;
		else bySeverity[sev].notConfigured++;

		// Category aggregation
		const cat = r.rule.section;
		if (!byCategory[cat]) byCategory[cat] = { passed: 0, failed: 0, notConfigured: 0, results: [] };
		if (r.status === 'pass') byCategory[cat].passed++;
		else if (r.status === 'fail') byCategory[cat].failed++;
		else byCategory[cat].notConfigured++;
		byCategory[cat].results.push(r);
	}

	return { totalRules: results.length, passed, failed, notConfigured, results, scorePercent, bySeverity, byCategory };
}
