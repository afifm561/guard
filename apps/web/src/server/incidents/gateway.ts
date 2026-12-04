import type { IncidentView } from "#/lib/incident-schemas";
import { currentMember } from "../access";
import { db } from "../auth";

const INCIDENT_DELIVERY_LEASE_MS = 10 * 60 * 1000;

function answer(body: unknown, status = 200): Response {
	return Response.json(body, { status, headers: { "cache-control": "private, no-store" } });
}

interface IncidentRow {
	incident_id: string;
	version: string;
	severity: string;
	state: string;
	happened: string;
	affected_services: string;
	different_credentials: string;
	unresolved_exposure: string | null;
	next_action: string;
	observed_at: number;
	evidence: string;
	track_issue: string;
	version_conflict_at: number | null;
	first_seen_at: number;
	last_seen_at: number;
	outcome: string | null;
	recipients: number | null;
	accepted: number | null;
	failed: number | null;
	claimed_at: number | null;
	finished_at: number | null;
}

const array = (text: string) => {
	try {
		const parsed = JSON.parse(text);
		return Array.isArray(parsed) ? parsed : [];
	} catch {
		return [];
	}
};

/**
 * The workspace's admitted incident projections and how their current material versions were
 * delivered. Members may read them; nobody outside the workspace can tell whether they exist.
 * Recipient outcomes are counts only, never addresses.
 */
export async function listIncidents(slug: string): Promise<IncidentView[] | null> {
	const member = await currentMember(slug);
	if (!member) return null;
	const { results } = await db.$client
		.prepare(
			`SELECT i.*, d.outcome, d.recipients, d.accepted, d.failed, d.claimed_at, d.finished_at
			FROM ops_incident i
			LEFT JOIN ops_incident_delivery d
				ON d.organization_id = i.organization_id AND d.incident_id = i.incident_id
				AND d.version = i.version
			WHERE i.organization_id = ?1
			ORDER BY i.observed_at DESC, i.incident_id`,
		)
		.bind(member.membership.workspaceId)
		.all<IncidentRow>();
	const now = Date.now();
	return results.map((row) => ({
		incidentId: row.incident_id,
		version: row.version,
		severity: row.severity,
		state: row.state,
		happened: row.happened,
		affectedServices: array(row.affected_services),
		differentCredentials: array(row.different_credentials),
		unresolvedExposure: row.unresolved_exposure,
		nextAction: row.next_action,
		observedAt: row.observed_at,
		evidence: array(row.evidence),
		trackIssue: row.track_issue,
		versionConflict: row.version_conflict_at !== null,
		firstSeenAt: row.first_seen_at,
		lastSeenAt: row.last_seen_at,
		delivery:
			row.outcome === null
				? null
				: {
						outcome:
							row.outcome === "sending" &&
							(row.claimed_at ?? now) < now - INCIDENT_DELIVERY_LEASE_MS
								? "ambiguous"
								: row.outcome,
						recipients: row.recipients,
						accepted: row.accepted,
						failed: row.failed,
						claimedAt: row.claimed_at,
						finishedAt: row.finished_at,
					},
	}));
}

export async function readIncidents(slug: string): Promise<Response> {
	const incidents = await listIncidents(slug);
	if (!incidents) return answer({ ok: false, error: "Not found" }, 404);
	return answer({ ok: true, incidents });
}
