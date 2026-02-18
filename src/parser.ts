/**
 * GPO XML Parser & Analyzer — TypeScript client-side port
 * Parses Microsoft Group Policy XML exports and analyzes them
 * for conflicts, duplicates, empty/disabled/unlinked GPOs.
 *
 * All processing happens entirely in the browser — the raw XML
 * never leaves the user's machine.
 */

// ─── Types ──────────────────────────────────────────────────────────────────

export interface GpoSetting {
	category: string;
	type: string;
	name: string;
	value: string;
	detail: string;
}

export interface GpoLink {
	path: string;
	enabled: string;
	noOverride: string;
}

export interface GpoSection {
	enabled: boolean;
	version: string;
	settings: GpoSetting[];
}

export interface Gpo {
	name: string;
	guid: string;
	domain: string;
	created: string;
	modified: string;
	links: GpoLink[];
	computer: GpoSection;
	user: GpoSection;
	isEmpty: boolean;
	isDisabled: boolean;
	hasNoLinks: boolean;
}

export interface ConflictEntry {
	gpoName: string;
	value: string;
	detail: string;
	/** Deepest SOMPath this GPO is linked to (determines precedence) */
	linkPath: string;
	/** Depth of the deepest link (more specific OU = higher number = wins) */
	linkDepth: number;
	/** True if any link has NoOverride/Enforced set */
	enforced: boolean;
	/** Computed precedence score: enforced GPOs get +1000, plus link depth */
	precedence: number;
	/** True if this entry is the effective (winning) policy */
	isApplied: boolean;
}

export interface Conflict {
	section: string;
	type: string;
	name: string;
	gpos: ConflictEntry[];
}

export interface Duplicate {
	section: string;
	type: string;
	name: string;
	value: string;
	gpoNames: string[];
}

export interface GpoSummary {
	name: string;
	guid: string;
	domain: string;
	created: string;
	modified: string;
	links: string[];
	computerEnabled: boolean;
	userEnabled: boolean;
	isEmpty: boolean;
	categories: string[];
	settingCount: number;
	settings: GpoSetting[];
	explanation: string;
}

export interface Audit {
	total: number;
	emptyGpos: Gpo[];
	disabledGpos: Gpo[];
	unlinkedGpos: Gpo[];
	conflicts: Conflict[];
	duplicates: Duplicate[];
	gpoSummaries: GpoSummary[];
}

// ─── Namespace URIs ─────────────────────────────────────────────────────────

const NS_GP = 'http://www.microsoft.com/GroupPolicy/Settings';
const NS_TYPES = 'http://www.microsoft.com/GroupPolicy/Types';
const NS_SEC = 'http://www.microsoft.com/GroupPolicy/Types/Security';
const NS_SECURITY = 'http://www.microsoft.com/GroupPolicy/Settings/Security';
const NS_REGISTRY = 'http://www.microsoft.com/GroupPolicy/Settings/Registry';
const NS_WINREG = 'http://www.microsoft.com/GroupPolicy/Settings/Windows/Registry';
const NS_SERVICES = 'http://www.microsoft.com/GroupPolicy/Settings/Services';
const NS_DRIVEMAPS = 'http://www.microsoft.com/GroupPolicy/Settings/DriveMaps';
const NS_PRINTERS = 'http://www.microsoft.com/GroupPolicy/Settings/Printers';
const NS_PCONN = 'http://www.microsoft.com/GroupPolicy/Settings/PrinterConnections';
const NS_SCRIPTS = 'http://www.microsoft.com/GroupPolicy/Settings/Scripts';
const NS_SOFTWARE = 'http://www.microsoft.com/GroupPolicy/Settings/SoftwareInstallation';
const NS_SHORTCUTS = 'http://www.microsoft.com/GroupPolicy/Settings/Shortcuts';
const NS_FILES = 'http://www.microsoft.com/GroupPolicy/Settings/Files';
const NS_FIREWALL = 'http://www.microsoft.com/GroupPolicy/Settings/WindowsFirewall';
const NS_AUDIT_ADV = 'http://www.microsoft.com/GroupPolicy/Settings/Auditing';
const NS_IE = 'http://www.microsoft.com/GroupPolicy/Settings/InternetExplorer';

// ─── XML Helpers ────────────────────────────────────────────────────────────

function findAll(parent: Element, ns: string, localName: string): Element[] {
	return Array.from(parent.getElementsByTagNameNS(ns, localName));
}

function findFirst(parent: Element, ns: string, localName: string): Element | null {
	return parent.getElementsByTagNameNS(ns, localName)[0] ?? null;
}

function textOf(parent: Element, ns: string, localName: string): string {
	const el = findFirst(parent, ns, localName);
	return el?.textContent?.trim() ?? '';
}

// ─── Main Parser ────────────────────────────────────────────────────────────

export function parseGpoXml(rawText: string): Gpo[] {
	let text = rawText;

	// Strip BOM if present (UTF-16 decoder preserves it)
	if (text.charCodeAt(0) === 0xfeff) {
		text = text.slice(1);
	}

	// Sanitize XML processing instruction — remove encoding declaration
	// (it's meaningless for string parsing and can confuse DOMParser)
	text = text.replace(/^<\?xml[^?]*\?>/, '<?xml version="1.0"?>');

	const parser = new DOMParser();
	const doc = parser.parseFromString(text, 'text/xml');

	const errorNode = doc.querySelector('parsererror');
	if (errorNode) {
		throw new Error(`XML parse error: ${errorNode.textContent}`);
	}

	const root = doc.documentElement;

	// Handle single-GPO exports where <GPO> is the root element
	// (e.g. individual gpreport.xml from backup folders or per-GPO exports)
	if (root.localName === 'GPO' && root.namespaceURI === NS_GP) {
		return [parseSingleGpo(root)];
	}

	const gpoElements = findAll(root, NS_GP, 'GPO');
	if (gpoElements.length === 0) {
		throw new Error('No GPO data found in the XML file. Make sure this is a Group Policy report exported with Get-GPOReport.');
	}
	return gpoElements.map(parseSingleGpo);
}

export function parseGpoXmlBytes(rawBytes: ArrayBuffer): Gpo[] {
	// Try UTF-16 first (BOM detection), then UTF-8
	const u8 = new Uint8Array(rawBytes);
	let text: string;
	if ((u8[0] === 0xff && u8[1] === 0xfe) || (u8[0] === 0xfe && u8[1] === 0xff)) {
		const decoder = new TextDecoder('utf-16');
		text = decoder.decode(rawBytes);
	} else {
		const decoder = new TextDecoder('utf-8');
		text = decoder.decode(rawBytes);
	}
	return parseGpoXml(text);
}

// ─── Single GPO Parser ─────────────────────────────────────────────────────

function parseSingleGpo(gpoEl: Element): Gpo {
	const name = textOf(gpoEl, NS_GP, 'Name');
	const ident = findFirst(gpoEl, NS_GP, 'Identifier');
	const guid = ident ? textOf(ident, NS_TYPES, 'Identifier') : '';
	const domain = ident ? textOf(ident, NS_TYPES, 'Domain') : '';
	const created = textOf(gpoEl, NS_GP, 'CreatedTime');
	const modified = textOf(gpoEl, NS_GP, 'ModifiedTime');

	const links: GpoLink[] = findAll(gpoEl, NS_GP, 'LinksTo').map((linkEl) => ({
		path: textOf(linkEl, NS_GP, 'SOMPath'),
		enabled: textOf(linkEl, NS_GP, 'Enabled'),
		noOverride: textOf(linkEl, NS_GP, 'NoOverride')
	}));

	const computer = parseSection(gpoEl, 'Computer');
	const user = parseSection(gpoEl, 'User');

	const isEmpty = computer.settings.length === 0 && user.settings.length === 0;
	const isDisabled = !computer.enabled && !user.enabled;
	const hasNoLinks = links.length === 0;

	return { name, guid, domain, created, modified, links, computer, user, isEmpty, isDisabled, hasNoLinks };
}

function parseSection(gpoEl: Element, sectionName: string): GpoSection {
	const secEl = findFirst(gpoEl, NS_GP, sectionName);
	const section: GpoSection = { enabled: true, version: '', settings: [] };

	if (!secEl) return section;

	section.enabled = textOf(secEl, NS_GP, 'Enabled').toLowerCase() === 'true';
	section.version = textOf(secEl, NS_GP, 'VersionDirectory');

	for (const extData of findAll(secEl, NS_GP, 'ExtensionData')) {
		const extName = textOf(extData, NS_GP, 'Name');
		// Process ALL Extension elements inside each ExtensionData block
		// (some exports put multiple extensions in a single ExtensionData)
		for (const extension of findAll(extData, NS_GP, 'Extension')) {
			section.settings.push(...parseExtension(extension, extName));
		}
	}

	return section;
}

// ─── Extension Parsers ──────────────────────────────────────────────────────

function parseExtension(extEl: Element, extName: string): GpoSetting[] {
	const settings: GpoSetting[] = [];

	// ── Security Settings ──
	const securityCategory = (stype: string) => {
		const catMap: Record<string, string> = {
			Password: 'Security Settings / Account Policies / Password Policy',
			Lockout: 'Security Settings / Account Policies / Account Lockout Policy',
			Kerberos: 'Security Settings / Account Policies / Kerberos Policy'
		};
		return extName || catMap[stype] || 'Security Settings / Account Policies';
	};

	for (const acct of findAll(extEl, NS_SECURITY, 'Account')) {
		const n = textOf(acct, NS_SECURITY, 'Name');

		if (n) {
			// Standard flat format: <Account><Name>MinimumPasswordLength</Name><SettingNumber>14</SettingNumber><Type>Password</Type></Account>
			const stype = textOf(acct, NS_SECURITY, 'Type');
			const val =
				textOf(acct, NS_SECURITY, 'SettingNumber') ||
				textOf(acct, NS_SECURITY, 'SettingBoolean');
			settings.push({
				category: securityCategory(stype),
				type: `Account (${stype})`,
				name: n,
				value: val,
				detail: explainSecurityAccount(n, val, stype)
			});
		} else {
			// Nested format: <Account><Password><MinimumLength>14</MinimumLength><Complexity>true</Complexity></Password></Account>
			for (const subGroup of Array.from(acct.children)) {
				const stype = subGroup.localName; // "Password", "Lockout", etc.
				for (const settingEl of Array.from(subGroup.children)) {
					const settingName = settingEl.localName;
					const settingValue = settingEl.textContent?.trim() ?? '';
					const canonicalName = mapNestedAccountName(stype, settingName);
					settings.push({
						category: securityCategory(stype),
						type: `Account (${stype})`,
						name: canonicalName,
						value: settingValue,
						detail: explainSecurityAccount(canonicalName, settingValue, stype)
					});
				}
			}
		}
	}

	for (const audit of findAll(extEl, NS_SECURITY, 'Audit')) {
		const n = textOf(audit, NS_SECURITY, 'Name');
		const success = textOf(audit, NS_SECURITY, 'SuccessAttempts');
		const failure = textOf(audit, NS_SECURITY, 'FailureAttempts');
		const val = `Success=${success}, Failure=${failure}`;
		const parts: string[] = [];
		if (success === 'true') parts.push('successes');
		if (failure === 'true') parts.push('failures');
		settings.push({
			category: extName || 'Security Settings / Local Policies / Audit Policy',
			type: 'Audit Policy',
			name: n,
			value: val,
			detail: `Audit ${n}: logs ${parts.join('/')}`
		});
	}

	for (const ura of findAll(extEl, NS_SECURITY, 'UserRightsAssignment')) {
		const n = textOf(ura, NS_SECURITY, 'Name');
		const members: string[] = [];
		for (const m of findAll(ura, NS_SECURITY, 'Member')) {
			const mname = textOf(m, NS_TYPES, 'Name') || textOf(m, NS_TYPES, 'SID');
			if (mname) members.push(mname);
		}
		settings.push({
			category: extName || 'Security Settings / Local Policies / User Rights Assignment',
			type: 'User Rights',
			name: n,
			value: members.join(', '),
			detail: `Grants '${n}' to: ${members.join(', ')}`
		});
	}

	for (const so of findAll(extEl, NS_SECURITY, 'SecurityOptions')) {
		const keyname =
			textOf(so, NS_SECURITY, 'KeyName') ||
			textOf(so, NS_SECURITY, 'SystemAccessPolicyName');
		const val = textOf(so, NS_SECURITY, 'SettingNumber');
		const display = findFirst(so, NS_SECURITY, 'Display');
		const friendly = display ? textOf(display, NS_SECURITY, 'Name') : '';
		settings.push({
			category: extName || 'Security Settings / Local Policies / Security Options',
			type: 'Security Option',
			name: friendly || keyname,
			value: val,
			detail: `${friendly || keyname} = ${val}`
		});
	}

	for (const svc of findAll(extEl, NS_SECURITY, 'SystemServices')) {
		const n = textOf(svc, NS_SECURITY, 'Name');
		const mode = textOf(svc, NS_SECURITY, 'StartupMode');
		settings.push({
			category: extName || 'Security Settings / System Services',
			type: 'System Service',
			name: n,
			value: mode,
			detail: `Service '${n}' set to ${mode} startup`
		});
	}

	// ── Event Log Settings ──
	for (const el of findAll(extEl, NS_SECURITY, 'EventLog')) {
		const n = textOf(el, NS_SECURITY, 'Name');
		const logName = textOf(el, NS_SECURITY, 'Log');
		const maxSize = textOf(el, NS_SECURITY, 'MaximumLogSize');
		const retention = textOf(el, NS_SECURITY, 'AuditLogRetentionPeriod');
		const retentionDays = textOf(el, NS_SECURITY, 'RetentionDays');
		const parts: string[] = [];
		if (maxSize) parts.push(`Max size: ${maxSize} KB`);
		if (retention) parts.push(`Retention: ${retention}`);
		if (retentionDays) parts.push(`${retentionDays} days`);
		settings.push({
			category: extName || 'Security Settings / Event Log',
			type: 'Event Log',
			name: n || logName || 'Event Log',
			value: parts.join(', ') || '(configured)',
			detail: `${n || logName || 'Event Log'}: ${parts.join(', ')}`
		});
	}

	// ── Restricted Groups ──
	for (const rg of findAll(extEl, NS_SECURITY, 'RestrictedGroups')) {
		const groupName = textOf(rg, NS_SECURITY, 'GroupName');
		const members: string[] = [];
		for (const m of findAll(rg, NS_SECURITY, 'Member')) {
			const mname = textOf(m, NS_TYPES, 'Name') || textOf(m, NS_TYPES, 'SID') || m.textContent?.trim() || '';
			if (mname) members.push(mname);
		}
		const memberOf: string[] = [];
		for (const m of findAll(rg, NS_SECURITY, 'Memberof')) {
			const mname = textOf(m, NS_TYPES, 'Name') || textOf(m, NS_TYPES, 'SID') || m.textContent?.trim() || '';
			if (mname) memberOf.push(mname);
		}
		const detail = members.length
			? `Members of '${groupName}': ${members.join(', ')}`
			: memberOf.length
			? `'${groupName}' is member of: ${memberOf.join(', ')}`
			: `Restricted group: ${groupName}`;
		settings.push({
			category: extName || 'Security Settings / Restricted Groups',
			type: 'Restricted Group',
			name: groupName,
			value: members.join(', ') || memberOf.join(', ') || '(configured)',
			detail
		});
	}

	// ── Registry Values (under SecuritySettings — NOT admin templates) ──
	for (const rv of findAll(extEl, NS_SECURITY, 'RegistryValues')) {
		const n = textOf(rv, NS_SECURITY, 'Name') || textOf(rv, NS_SECURITY, 'KeyName');
		const val = textOf(rv, NS_SECURITY, 'SettingNumber') || textOf(rv, NS_SECURITY, 'Value');
		const display = findFirst(rv, NS_SECURITY, 'Display');
		const friendly = display ? textOf(display, NS_SECURITY, 'Name') : '';
		settings.push({
			category: extName || 'Security Settings / Registry Values',
			type: 'Security Registry Value',
			name: friendly || n,
			value: val || '(configured)',
			detail: `${friendly || n} = ${val || '(configured)'}`
		});
	}

	// ── File System Security ──
	for (const fs of findAll(extEl, NS_SECURITY, 'File')) {
		const path = textOf(fs, NS_SECURITY, 'Path');
		const mode = textOf(fs, NS_SECURITY, 'Mode');
		settings.push({
			category: extName || 'Security Settings / File System',
			type: 'File Security',
			name: path,
			value: mode || '(permissions configured)',
			detail: `File/folder security on '${path}'${mode ? `: ${mode}` : ''}`
		});
	}

	// ── Registry Security (permissions, not values) ──
	for (const rs of findAll(extEl, NS_SECURITY, 'RegistrySecurity')) {
		const path = textOf(rs, NS_SECURITY, 'Path');
		const mode = textOf(rs, NS_SECURITY, 'Mode');
		settings.push({
			category: extName || 'Security Settings / Registry',
			type: 'Registry Security',
			name: path,
			value: mode || '(permissions configured)',
			detail: `Registry permissions on '${path}'${mode ? `: ${mode}` : ''}`
		});
	}

	// ── Advanced Audit Policy Configuration ──
	for (const apc of findAll(extEl, NS_AUDIT_ADV, 'AuditSetting')) {
		const subcat = textOf(apc, NS_AUDIT_ADV, 'SubcategoryName');
		const val = textOf(apc, NS_AUDIT_ADV, 'SettingValue');
		const valLabels: Record<string, string> = {
			'0': 'No Auditing',
			'1': 'Success',
			'2': 'Failure',
			'3': 'Success and Failure'
		};
		settings.push({
			category: extName || 'Advanced Audit Policy',
			type: 'Advanced Audit',
			name: subcat,
			value: valLabels[val] ?? val,
			detail: `Audit ${subcat}: ${valLabels[val] ?? val}`
		});
	}

	// ── IE Zone Settings (Internet Explorer Maintenance) ──
	for (const zone of findAll(extEl, NS_IE, 'Zone')) {
		const zoneName = textOf(zone, NS_IE, 'ZoneName') || zone.getAttribute('name') || '';
		for (const setting of findAll(zone, NS_IE, 'Setting')) {
			const n = textOf(setting, NS_IE, 'Name') || setting.getAttribute('name') || '';
			const val = textOf(setting, NS_IE, 'Value') || setting.getAttribute('value') || '';
			if (n) {
				settings.push({
					category: zoneName ? `IE Zone: ${zoneName}` : extName,
					type: 'IE Zone Setting',
					name: n,
					value: val,
					detail: `${zoneName ? `[${zoneName}] ` : ''}${n} = ${val}`
				});
			}
		}
	}

	// ── Registry / Admin Templates ──
	for (const policy of findAll(extEl, NS_REGISTRY, 'Policy')) {
		const n = textOf(policy, NS_REGISTRY, 'Name');
		const state = textOf(policy, NS_REGISTRY, 'State');
		const category = textOf(policy, NS_REGISTRY, 'Category');
		const explain = textOf(policy, NS_REGISTRY, 'Explain');
		settings.push({
			category: category ? `Admin Templates > ${category}` : extName,
			type: 'Admin Template Policy',
			name: n,
			value: state,
			detail: explain ? explain.slice(0, 200) : `Policy '${n}' is ${state}`
		});
	}

	// ── Windows Registry (GP Preferences) ──
	const actionMap: Record<string, string> = { U: 'Update', C: 'Create', R: 'Replace', D: 'Delete' };

	for (const rs of findAll(extEl, NS_WINREG, 'RegistrySettings')) {
		for (const reg of findAll(rs, NS_WINREG, 'Registry')) {
			const props = findFirst(reg, NS_WINREG, 'Properties');
			if (!props) continue;
			const hive = props.getAttribute('hive') ?? '';
			const key = props.getAttribute('key') ?? '';
			const vname = props.getAttribute('name') ?? '';
			const vtype = props.getAttribute('type') ?? '';
			const value = props.getAttribute('value') ?? '';
			const action = props.getAttribute('action') ?? '';
			const fullPath = vname ? `${hive}\\${key}\\${vname}` : `${hive}\\${key}`;
			const actionLabel = actionMap[action] ?? action;
			settings.push({
				category: 'Registry Preferences',
				type: 'Registry Preference',
				name: fullPath,
				value: `${actionLabel}: ${value} (${vtype})`,
				detail: `${actionLabel} ${vtype} at ${fullPath} = ${value}`
			});
		}
	}

	// ── Services (GP Preferences) ──
	for (const nsSvc of findAll(extEl, NS_SERVICES, 'NTServices')) {
		for (const svc of findAll(nsSvc, NS_SERVICES, 'NTService')) {
			const svcName = svc.getAttribute('name') ?? '';
			const props = findFirst(svc, NS_SERVICES, 'Properties');
			const startup = props?.getAttribute('startupType') ?? '';
			settings.push({
				category: 'Services',
				type: 'Service Preference',
				name: svcName,
				value: `Startup: ${startup}`,
				detail: `GP Preferences sets service '${svcName}' startup to ${startup}`
			});
		}
	}

	// ── Drive Maps ──
	for (const dm of findAll(extEl, NS_DRIVEMAPS, 'DriveMapSettings')) {
		for (const drive of findAll(dm, NS_DRIVEMAPS, 'Drive')) {
			const props = findFirst(drive, NS_DRIVEMAPS, 'Properties');
			if (!props) continue;
			const path = props.getAttribute('path') ?? '';
			const letter = props.getAttribute('letter') ?? '';
			const action = props.getAttribute('action') ?? '';
			const label = props.getAttribute('label') ?? '';
			const actionLabel = actionMap[action] ?? action;
			const filtersText = parseFilters(drive);
			settings.push({
				category: 'Drive Maps',
				type: 'Drive Map',
				name: `${letter}: -> ${path}`,
				value: `${actionLabel}${label ? ` (${label})` : ''}`,
				detail: `Maps drive ${letter}: to ${path}${filtersText ? ` for ${filtersText}` : ''}`
			});
		}
	}

	// ── Printers (GP Preferences) ──
	for (const prs of findAll(extEl, NS_PRINTERS, 'Printers')) {
		for (const sp of findAll(prs, NS_PRINTERS, 'SharedPrinter')) {
			const pname = sp.getAttribute('name') ?? '';
			const props = findFirst(sp, NS_PRINTERS, 'Properties');
			if (!props) continue;
			const path = props.getAttribute('path') ?? '';
			const def = props.getAttribute('default') ?? '0';
			const filtersText = parseFilters(sp);
			settings.push({
				category: 'Printers',
				type: 'Shared Printer',
				name: pname,
				value: `Path: ${path}${def === '1' ? ' (DEFAULT)' : ''}`,
				detail: `Deploys printer ${path}${def === '1' ? ' as default' : ''}${filtersText ? ` for ${filtersText}` : ''}`
			});
		}
	}

	// ── Printer Connections (deployed) ──
	for (const pc of findAll(extEl, NS_PCONN, 'PrinterConnection')) {
		const path = textOf(pc, NS_PCONN, 'Path');
		if (path) {
			settings.push({
				category: 'Deployed Printers',
				type: 'Printer Connection',
				name: path,
				value: 'Deployed',
				detail: `Deployed printer connection: ${path}`
			});
		}
	}

	// ── Scripts ──
	for (const script of findAll(extEl, NS_SCRIPTS, 'Script')) {
		const cmd = textOf(script, NS_SCRIPTS, 'Command');
		const stype = textOf(script, NS_SCRIPTS, 'Type');
		const order = textOf(script, NS_SCRIPTS, 'Order');
		settings.push({
			category: 'Scripts',
			type: `Script (${stype})`,
			name: cmd,
			value: `Type: ${stype}, Order: ${order}`,
			detail: `${stype} script: ${cmd}`
		});
	}

	// ── Software Installation ──
	for (const msi of findAll(extEl, NS_SOFTWARE, 'MsiApplication')) {
		const appName = textOf(msi, NS_SOFTWARE, 'Name');
		const deployType = textOf(msi, NS_SOFTWARE, 'DeploymentType');
		const path = textOf(msi, NS_SOFTWARE, 'Path');
		settings.push({
			category: 'Software Installation',
			type: 'MSI Application',
			name: appName,
			value: `${deployType}: ${path}`,
			detail: `Installs '${appName}' via ${deployType} from ${path}`
		});
	}

	// ── Shortcuts ──
	for (const scSet of findAll(extEl, NS_SHORTCUTS, 'ShortcutSettings')) {
		for (const sc of findAll(scSet, NS_SHORTCUTS, 'Shortcut')) {
			const scName = sc.getAttribute('name') ?? '';
			const props = findFirst(sc, NS_SHORTCUTS, 'Properties');
			if (!props) continue;
			const target = props.getAttribute('targetPath') ?? '';
			const shortcutPath = props.getAttribute('shortcutPath') ?? '';
			settings.push({
				category: 'Shortcuts',
				type: 'Shortcut',
				name: scName,
				value: `Target: ${target}`,
				detail: `Shortcut '${scName}' at ${shortcutPath} -> ${target}`
			});
		}
	}

	// ── Files ──
	for (const fs of findAll(extEl, NS_FILES, 'FilesSettings')) {
		for (const fi of findAll(fs, NS_FILES, 'File')) {
			const fname = fi.getAttribute('name') ?? '';
			const props = findFirst(fi, NS_FILES, 'Properties');
			if (!props) continue;
			const fromPath = props.getAttribute('fromPath') ?? '';
			const toPath = props.getAttribute('targetPath') ?? '';
			settings.push({
				category: 'Files',
				type: 'File Deployment',
				name: fname,
				value: `${fromPath} -> ${toPath}`,
				detail: `Copies file from ${fromPath} to ${toPath}`
			});
		}
	}

	// ── Firewall ──
	for (const rule of findAll(extEl, NS_FIREWALL, 'InboundFirewallRules')) {
		const rname = textOf(rule, NS_FIREWALL, 'Name');
		const action = textOf(rule, NS_FIREWALL, 'Action');
		const direction = textOf(rule, NS_FIREWALL, 'Dir');
		const active = textOf(rule, NS_FIREWALL, 'Active');
		const app = textOf(rule, NS_FIREWALL, 'App');
		settings.push({
			category: 'Windows Firewall',
			type: 'Firewall Rule',
			name: rname,
			value: `Action: ${action}, Dir: ${direction}, Active: ${active}`,
			detail: `Firewall rule '${rname}': ${action} ${direction}${app ? ` for ${app}` : ''}`
		});
	}

	for (const profileName of ['DomainProfile', 'PublicProfile', 'PrivateProfile']) {
		const profile = findFirst(extEl, NS_FIREWALL, profileName);
		if (!profile) continue;
		const fwEnabled = textOf(profile, NS_FIREWALL, 'EnableFirewall');
		const inbound = textOf(profile, NS_FIREWALL, 'DefaultInboundAction');
		const outbound = textOf(profile, NS_FIREWALL, 'DefaultOutboundAction');
		if (fwEnabled || inbound || outbound) {
			settings.push({
				category: 'Windows Firewall',
				type: 'Firewall Profile',
				name: profileName.replace('Profile', ' Profile'),
				value: `Enabled: ${fwEnabled}, Inbound: ${inbound}, Outbound: ${outbound}`,
				detail: `${profileName}: Firewall ${fwEnabled === 'true' ? 'ON' : 'OFF'}`
			});
		}
	}

	// ── Catch-all: namespace-agnostic generic extraction ──
	if (settings.length === 0) {
		// Try to extract settings generically by walking child elements
		const extracted = extractGenericSettings(extEl, extName);
		if (extracted.length > 0) {
			settings.push(...extracted);
		} else if (extName) {
			settings.push({
				category: extName,
				type: 'Other',
				name: extName,
				value: '(settings present)',
				detail: `${extName} settings are configured`
			});
		}
	}

	return settings;
}

/**
 * Namespace-agnostic fallback: walks direct children of the Extension element
 * and extracts setting-like data. Handles cases where the namespace
 * differs from what we expect (e.g., different export tools or versions).
 */
function extractGenericSettings(extEl: Element, extName: string): GpoSetting[] {
	const settings: GpoSetting[] = [];
	for (const child of Array.from(extEl.children)) {
		const tag = child.localName;
		// Skip metadata elements
		if (tag === 'Blocked' || tag === 'Extension') continue;

		// Try to find Name/Value patterns inside this child
		let name = '';
		let value = '';
		let detail = '';

		// Look for common child elements by localName (namespace-agnostic)
		for (const sub of Array.from(child.children)) {
			const subTag = sub.localName;
			const subText = sub.textContent?.trim() ?? '';
			if (subTag === 'Name' || subTag === 'KeyName' || subTag === 'SystemAccessPolicyName') {
				if (!name) name = subText;
			} else if (subTag === 'SettingNumber' || subTag === 'SettingBoolean' || subTag === 'SettingString' || subTag === 'Value') {
				if (!value) value = subText;
			} else if (subTag === 'State') {
				if (!value) value = subText;
			} else if (subTag === 'Explain') {
				detail = subText.slice(0, 200);
			} else if (subTag === 'Type' || subTag === 'Category') {
				// Additional context but not primary name/value
			}
		}

		if (name || value) {
			settings.push({
				category: extName || 'Unknown',
				type: tag || 'Setting',
				name: name || tag,
				value: value || '(configured)',
				detail: detail || `${name || tag}${value ? ` = ${value}` : ''}`
			});
		}
	}
	return settings;
}

function parseFilters(parentEl: Element): string {
	const parts: string[] = [];
	for (const child of Array.from(parentEl.children)) {
		if (child.tagName.includes('Filters') || child.localName.includes('Filters')) {
			for (const filt of Array.from(child.children)) {
				const name = filt.getAttribute('name') ?? '';
				if (name) parts.push(name);
			}
		}
	}
	return parts.join(', ');
}

function explainSecurityAccount(name: string, value: string, stype: string): string {
	const explanations: Record<string, string> = {
		LockoutBadCount: `Account locks after ${value} failed login attempts`,
		LockoutDuration: `Locked accounts auto-unlock after ${value} minutes`,
		ResetLockoutCount: `Failed login counter resets after ${value} minutes`,
		AllowAdministratorLockout: `Administrator account ${value === 'true' ? 'CAN' : 'CANNOT'} be locked out`,
		MaximumPasswordAge: `Passwords expire after ${value} days`,
		MinimumPasswordAge: `Users must wait ${value} days before changing password`,
		MinimumPasswordLength: `Passwords must be at least ${value} characters`,
		PasswordComplexity: `Password complexity requirements ${value === 'true' ? 'ENABLED' : 'DISABLED'}`,
		PasswordHistorySize: `Remembers last ${value} passwords to prevent reuse`,
		ClearTextPassword: `Reversible encryption ${value === 'true' ? 'ENABLED' : 'DISABLED'}`,
		MaxClockSkew: `Max Kerberos clock skew tolerance: ${value} minutes`,
		MaxRenewAge: `Kerberos ticket renewal lifetime: ${value} days`,
		MaxServiceAge: `Kerberos service ticket lifetime: ${value} minutes`,
		MaxTicketAge: `Kerberos user ticket lifetime: ${value} hours`,
		TicketValidateClient: `Kerberos client validation ${value === 'true' ? 'ENABLED' : 'DISABLED'}`
	};
	return explanations[name] ?? `${name} (${stype}) = ${value}`;
}

/**
 * Maps nested Account sub-element names to canonical flat names.
 * Example: Password > MinimumLength → MinimumPasswordLength
 * This ensures cross-format conflict detection works correctly.
 */
function mapNestedAccountName(group: string, settingName: string): string {
	const map: Record<string, Record<string, string>> = {
		Password: {
			MinimumLength: 'MinimumPasswordLength',
			Complexity: 'PasswordComplexity',
			HistorySize: 'PasswordHistorySize',
			MaximumAge: 'MaximumPasswordAge',
			MinimumAge: 'MinimumPasswordAge',
			ClearText: 'ClearTextPassword',
			ReversibleEncryption: 'ClearTextPassword'
		},
		Lockout: {
			BadCount: 'LockoutBadCount',
			Duration: 'LockoutDuration',
			ResetCount: 'ResetLockoutCount',
			AllowAdministratorLockout: 'AllowAdministratorLockout'
		},
		Kerberos: {
			MaxClockSkew: 'MaxClockSkew',
			MaxRenewAge: 'MaxRenewAge',
			MaxServiceAge: 'MaxServiceAge',
			MaxTicketAge: 'MaxTicketAge',
			TicketValidateClient: 'TicketValidateClient'
		}
	};
	return map[group]?.[settingName] ?? settingName;
}

// ─── Analysis Engine ────────────────────────────────────────────────────────

export function analyzeGpos(gpos: Gpo[]): Audit {
	const audit: Audit = {
		total: gpos.length,
		emptyGpos: [],
		disabledGpos: [],
		unlinkedGpos: [],
		conflicts: [],
		duplicates: [],
		gpoSummaries: []
	};

	for (const gpo of gpos) {
		if (gpo.isEmpty) audit.emptyGpos.push(gpo);
		if (gpo.isDisabled) audit.disabledGpos.push(gpo);
		if (gpo.hasNoLinks) audit.unlinkedGpos.push(gpo);
	}

	// Build GPO precedence map from link data
	// AD precedence: Local → Site → Domain → OU (child OU overrides parent)
	// Deeper SOMPath = more specific = higher effective priority
	// Enforced (NoOverride) GPOs always win regardless of depth
	const gpoPrecedenceMap = new Map<string, { linkPath: string; linkDepth: number; enforced: boolean; precedence: number }>();
	for (const gpo of gpos) {
		let deepestPath = '';
		let deepestDepth = 0;
		let enforced = false;
		for (const link of gpo.links) {
			if (link.enabled.toLowerCase() !== 'true') continue;
			const depth = link.path.split('/').filter(Boolean).length;
			if (link.noOverride.toLowerCase() === 'true') enforced = true;
			if (depth > deepestDepth) {
				deepestDepth = depth;
				deepestPath = link.path;
			}
		}
		const precedence = (enforced ? 1000 : 0) + deepestDepth;
		gpoPrecedenceMap.set(gpo.name, { linkPath: deepestPath, linkDepth: deepestDepth, enforced, precedence });
	}

	// Conflict & duplicate detection
	const settingMap = new Map<string, ConflictEntry[]>();

	for (const gpo of gpos) {
		for (const sectionName of ['computer', 'user'] as const) {
			for (const s of gpo[sectionName].settings) {
				const key = `${sectionName}|${s.category}|${s.type}|${s.name}`;
				if (!settingMap.has(key)) settingMap.set(key, []);
				const prec = gpoPrecedenceMap.get(gpo.name) ?? { linkPath: '', linkDepth: 0, enforced: false, precedence: 0 };
				settingMap.get(key)!.push({
					gpoName: gpo.name,
					value: s.value,
					detail: s.detail,
					linkPath: prec.linkPath,
					linkDepth: prec.linkDepth,
					enforced: prec.enforced,
					precedence: prec.precedence,
					isApplied: false
				});
			}
		}
	}

	for (const [key, entries] of settingMap) {
		if (entries.length <= 1) continue;
		const parts = key.split('|');
		const section = parts[0];
		const stype = parts[2];
		const sname = parts.slice(3).join('|'); // rejoin in case name contains '|'
		const uniqueValues = new Set(entries.map((e) => e.value));

		if (uniqueValues.size > 1) {
			// Sort by precedence descending — highest precedence first
			entries.sort((a, b) => b.precedence - a.precedence);
			// Mark the winner (highest precedence)
			if (entries.length > 0) entries[0].isApplied = true;
			audit.conflicts.push({
				section: section.charAt(0).toUpperCase() + section.slice(1),
				type: stype,
				name: sname,
				gpos: entries
			});
		} else {
			audit.duplicates.push({
				section: section.charAt(0).toUpperCase() + section.slice(1),
				type: stype,
				name: sname,
				value: entries[0].value,
				gpoNames: entries.map((e) => e.gpoName)
			});
		}
	}

	// GPO Summaries
	for (const gpo of gpos) {
		const allSettings = [...gpo.computer.settings, ...gpo.user.settings];
		const categories = [...new Set(allSettings.map((s) => s.category))].sort();
		audit.gpoSummaries.push({
			name: gpo.name,
			guid: gpo.guid,
			domain: gpo.domain,
			created: gpo.created.slice(0, 10),
			modified: gpo.modified.slice(0, 10),
			links: gpo.links.map((l) => l.path),
			computerEnabled: gpo.computer.enabled,
			userEnabled: gpo.user.enabled,
			isEmpty: gpo.isEmpty,
			categories,
			settingCount: allSettings.length,
			settings: allSettings,
			explanation: explainGpo(gpo)
		});
	}

	return audit;
}

function explainGpo(gpo: Gpo): string {
	if (gpo.isEmpty) return 'This GPO has no configured settings and is safe to delete.';
	if (gpo.isDisabled) return 'Both Computer and User sections are disabled. This GPO has no effect.';

	const catMap = new Map<string, GpoSetting[]>();
	for (const s of [...gpo.computer.settings, ...gpo.user.settings]) {
		if (!catMap.has(s.category)) catMap.set(s.category, []);
		catMap.get(s.category)!.push(s);
	}

	const parts: string[] = [];
	for (const [cat, items] of [...catMap.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
		const descs = items.slice(0, 5).map((s) => s.detail);
		const remaining = items.length - 5;
		let summary = descs.join('; ');
		if (remaining > 0) summary += ` (+${remaining} more)`;
		parts.push(`[${cat}] ${summary}`);
	}

	return parts.length ? parts.join(' | ') : 'GPO has settings but could not generate summary.';
}
