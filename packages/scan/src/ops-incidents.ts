import { z } from "zod";

/**
 * The minimized impact projection Ops may publish in its private repository. Guard accepts this
 * shape and nothing else: the file is evidence about a credential incident, so free-form payloads,
 * addresses, secret-looking assignments and customer data stop at this boundary.
 */
export const OPS_INCIDENTS_PREFIX = ".gateweave/ops-incidents/";
export const MAX_OPS_INCIDENT_BYTES = 64 * 1024;
export const MAX_OPS_INCIDENT_FILES = 20;

// biome-ignore lint/suspicious/noControlCharactersInRegex: intentional control-character rejection
const TEXTCONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /(?:^|[^0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:[^0-9a-f:]|$)/i;
const SECRET_ASSIGNMENT =
	/(?:authorization|api[_-]?key|client[_-]?secret|cookie|password|token)\s*[:=]\s*\S+/i;
const BEARER = /\bbearer\s+[A-Za-z0-9._~-]{8,}/i;
const KNOWN_SECRET = /(?:github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|gwid_cs_|cfpat_|cf-token-)/i;

function cleanText(max: number) {
	return z
		.string()
		.trim()
		.min(1)
		.max(max)
		.refine(
			(value) =>
				!TEXTCONTROL.test(value) &&
				!EMAIL.test(value) &&
				!IPV4.test(value) &&
				!IPV6.test(value) &&
				!SECRET_ASSIGNMENT.test(value) &&
				!BEARER.test(value) &&
				!KNOWN_SECRET.test(value),
			"holds data an impact projection may not carry",
		);
}

function httpsUrl(url: string): URL | null {
	try {
		const parsed = new URL(url);
		return parsed.protocol === "https:" && !parsed.username && !parsed.password ? parsed : null;
	} catch {
		return null;
	}
}

function trackIssueUrl(incident: string) {
	return z.string().refine((value) => {
		const parsed = httpsUrl(value);
		return (
			parsed?.host === "track.gateweave.com" &&
			parsed.pathname === `/gateweave/issue/${incident}` &&
			parsed.search === "" &&
			parsed.hash === ""
		);
	}, "is not the incident's allowlisted Track issue");
}

function evidenceUrl() {
	return z.string().refine((value) => {
		const parsed = httpsUrl(value);
		if (!parsed) return false;
		return (
			parsed.host === "track.gateweave.com" ||
			(parsed.host === "github.com" && parsed.pathname.startsWith("/gateweavehq/ops/"))
		);
	}, "is not an allowlisted evidence link");
}

const schema = (incident: string) =>
	z
		.object({
			format: z.literal("gateweave-ops-incident/v1"),
			incident: z.literal(incident),
			version: z
				.string()
				.min(8)
				.max(120)
				.regex(/^[A-Za-z0-9][A-Za-z0-9._:+/-]*$/, "is not a stable version"),
			severity: z.enum(["critical", "high", "moderate", "low", "unknown"]),
			state: z.enum(["confirmed", "contained", "resolved"]),
			happened: cleanText(500),
			affectedServices: z.array(cleanText(160)).max(12),
			differentCredentials: z.array(cleanText(160)).max(12),
			unresolvedExposure: cleanText(500).nullable(),
			nextAction: cleanText(300),
			observedAt: z
				.string()
				.regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/)
				.refine((value) => !Number.isNaN(Date.parse(value)), "is not a UTC time"),
			evidence: z.array(z.strictObject({ label: cleanText(120), url: evidenceUrl() })).max(5),
			trackIssue: trackIssueUrl(incident),
		})
		.strict();

export type OpsIncident = z.output<ReturnType<typeof schema>>;

export type OpsIncidentParse = { incident: OpsIncident; material: string } | { error: string };

/** The incident id its file name carries, such as SYNTHETIC-1. Null for every other path. */
export function opsIncidentFileId(path: string): string | null {
	if (!path.startsWith(OPS_INCIDENTS_PREFIX) || !path.endsWith(".json")) return null;
	const id = path.slice(OPS_INCIDENTS_PREFIX.length, -".json".length);
	return /^[A-Z]{2,12}-[1-9]\d{0,5}$/.test(id) ? id : null;
}

/** Keys in one fixed order, so two parses of the same facts compare byte for byte. */
export function canonicalOpsIncident(incident: OpsIncident): string {
	return JSON.stringify({
		format: incident.format,
		incident: incident.incident,
		version: incident.version,
		severity: incident.severity,
		state: incident.state,
		happened: incident.happened,
		affectedServices: incident.affectedServices,
		differentCredentials: incident.differentCredentials,
		unresolvedExposure: incident.unresolvedExposure,
		nextAction: incident.nextAction,
		observedAt: incident.observedAt,
		evidence: incident.evidence,
		trackIssue: incident.trackIssue,
	});
}

/**
 * Parses one projection. The incident id comes from its reviewed file name as well as the file,
 * so a copied projection cannot masquerade as another incident.
 */
export function parseOpsIncident(path: string, text: string): OpsIncidentParse {
	const id = opsIncidentFileId(path);
	if (!id) return { error: "not an incident projection path" };
	let value: unknown;
	try {
		value = JSON.parse(text);
	} catch {
		return { error: "not JSON" };
	}
	const parsed = schema(id).safeParse(value);
	if (!parsed.success) return { error: "not the incident projection shape" };
	return { incident: parsed.data, material: canonicalOpsIncident(parsed.data) };
}
