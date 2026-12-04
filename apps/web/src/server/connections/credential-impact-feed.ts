import {
	type CredentialImpactIncident,
	readCredentialImpactSource,
	readCredentialImpactSourceV2,
} from "@gateweave/guard-scan";
import type { Database } from "../db";
import { isSealer, sealerFor } from "../secrets";
import {
	type CredentialImpactBinding,
	type CredentialImpactSettings,
	credentialImpactBinding,
	credentialImpactTarget,
} from "./credential-impact-settings";
import { SCAN_LEASE_MS, type ScanDeps, upstreamOptions } from "./scan";
import { tokenPlace } from "./tokens";

const FEED_INTERVAL_MS = 60 * 60 * 1000;
const TITLES: Record<CredentialImpactIncident["state"], string> = {
	"active-exposure": "An exposed credential is still active",
	contained: "A credential exposure has been contained",
	resolved: "A credential incident has been resolved",
};

interface ClaimedFeed {
	organization_id: string;
	connection_id: string;
	binding_id: string;
	token_sealed: string;
}

function claim(db: Database, binding: CredentialImpactBinding, now: number) {
	return db.$client
		.prepare(
			`UPDATE credential_impact_feed SET scan_started_at = ?1
			WHERE organization_id = ?2 AND next_scan_at <= ?1
				AND (scan_started_at IS NULL OR scan_started_at < ?3)
				AND EXISTS (
					SELECT 1 FROM connection
					WHERE id = credential_impact_feed.connection_id
						AND organization_id = credential_impact_feed.organization_id
						AND kind = 'github' AND github_repository_id = ?4 AND lower(target) = ?5
				)
			RETURNING organization_id, connection_id, binding_id, (
				SELECT token_sealed FROM connection WHERE id = credential_impact_feed.connection_id
			) AS token_sealed`,
		)
		.bind(
			now,
			binding.workspaceId,
			now - SCAN_LEASE_MS,
			binding.repositoryId,
			credentialImpactTarget(binding),
		)
		.first<ClaimedFeed>();
}

function fenceArgs(feed: ClaimedFeed, binding: CredentialImpactBinding, lease: number) {
	return [
		feed.organization_id,
		feed.connection_id,
		feed.binding_id,
		lease,
		feed.token_sealed,
		binding.repositoryId,
		credentialImpactTarget(binding),
	] as const;
}

const fence = `feed.organization_id = ?1 AND feed.connection_id = ?2 AND feed.binding_id = ?3
	AND feed.scan_started_at = ?4 AND EXISTS (
		SELECT 1 FROM connection
		WHERE id = feed.connection_id AND organization_id = feed.organization_id
			AND token_sealed = ?5 AND kind = 'github' AND github_repository_id = ?6 AND lower(target) = ?7
	)`;
const release = `UPDATE credential_impact_feed AS feed SET scan_started_at = NULL, next_scan_at = ?8
	WHERE ${fence}`;

async function reportRow(
	incident: CredentialImpactIncident,
	source?: { incidentId: string; revision: number; legacyRevision: number },
) {
	const impact = [...incident.impact].sort((a, b) =>
		a.component < b.component ? -1 : a.component > b.component ? 1 : 0,
	);
	const facts = impact.map(({ component, dependency, health }) => [component, dependency, health]);
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(
			JSON.stringify([incident.state, incident.severity, incident.nextAction, facts]),
		),
	);
	return {
		id: crypto.randomUUID(),
		report: { ...incident, impact },
		source,
		title: TITLES[incident.state],
		link: `https://track.gateweave.com/gateweave/issue/${incident.issue}`,
		hash: Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join(""),
	};
}

// Both writes select against the same prior revisions. The finding write comes first and the
// revision write follows in one D1 batch, so neither can persist without the other.
const newer = `WITH incoming AS (
	SELECT
		json_extract(value, '$.id') AS id,
		json_extract(value, '$.report.issue') AS issue_key,
		json_extract(value, '$.report.revision') AS revision,
		json_extract(value, '$.source.incidentId') AS source_incident_id,
		json_extract(value, '$.source.revision') AS source_revision,
		json_extract(value, '$.source.legacyRevision') AS legacy_revision,
		json_extract(value, '$.report.state') AS state,
		json_extract(value, '$.report.severity') AS severity,
		json_extract(value, '$.title') AS title,
		json_extract(value, '$.link') AS link,
		json_extract(value, '$.hash') AS material_hash,
		json_extract(value, '$.report') AS report_json
	FROM json_each(?9)
), accepted AS (
	SELECT incoming.*, previous.material_hash AS previous_hash
	FROM incoming
	LEFT JOIN credential_impact_revision AS previous
		ON previous.organization_id = ?1 AND previous.issue_key = incoming.issue_key
		AND previous.revision = (
			SELECT max(history.revision) FROM credential_impact_revision AS history
			WHERE history.organization_id = ?1 AND history.issue_key = incoming.issue_key
		)
	WHERE (previous.revision IS NULL OR incoming.revision > previous.revision)
		AND (
			(incoming.source_incident_id IS NULL AND previous.source_incident_id IS NULL)
			OR (incoming.source_incident_id IS NOT NULL
				AND (
					(previous.source_incident_id IS NULL
						AND incoming.legacy_revision = coalesce(previous.revision, 0))
					OR (previous.source_incident_id = incoming.source_incident_id
						AND incoming.legacy_revision = previous.revision - previous.source_revision
						AND incoming.source_revision > previous.source_revision)
				)
				AND (previous.revision IS NULL
					OR julianday(json_extract(incoming.report_json, '$.observedAt'))
						>= julianday(json_extract(previous.report_json, '$.observedAt')))
				AND NOT EXISTS (
					SELECT 1 FROM credential_impact_revision AS bound
					WHERE bound.organization_id = ?1 AND bound.source_incident_id = incoming.source_incident_id
						AND bound.issue_key <> incoming.issue_key
				)
			)
		)
		AND EXISTS (SELECT 1 FROM credential_impact_feed AS feed WHERE ${fence})
)`;

const upsertFindings = `${newer}
	INSERT INTO finding (id, organization_id, connection_id, fingerprint, source, severity, kind,
		subject, title, url, first_seen_at, last_seen_at, raised_at, notified_at, resolved_at,
		track_state, track_issue_key, track_issue_url, track_filed_at)
	SELECT id, ?1, ?2, 'credential-incident:' || issue_key, 'credential-incident', severity,
		'credential-incident', issue_key, title, link, ?8, ?8, ?8, ?8,
		CASE WHEN state = 'resolved' THEN ?8 ELSE NULL END, 'filed', issue_key, link, ?8
	FROM accepted WHERE true
	ON CONFLICT (organization_id, fingerprint) DO UPDATE SET
		connection_id = excluded.connection_id,
		severity = excluded.severity, title = excluded.title,
		last_seen_at = excluded.last_seen_at,
		resolved_at = CASE WHEN excluded.resolved_at IS NULL THEN NULL
			ELSE coalesce(finding.resolved_at, excluded.resolved_at) END,
		track_state = excluded.track_state, track_issue_key = excluded.track_issue_key,
		track_issue_url = excluded.track_issue_url
	WHERE finding.source = 'credential-incident'
		AND (finding.connection_id <> excluded.connection_id OR EXISTS (
			SELECT 1 FROM accepted
			WHERE issue_key = excluded.track_issue_key AND material_hash <> previous_hash
		))`;

const insertRevisions = `${newer}
	INSERT INTO credential_impact_revision (organization_id, issue_key, revision, connection_id,
		source_commit, source_incident_id, source_revision, material_hash, report_json, accepted_at, notice_state)
	SELECT ?1, issue_key, revision, ?2, ?10, source_incident_id, source_revision, material_hash, report_json, ?8,
		CASE
			WHEN previous_hash IS NULL AND state = 'active-exposure' THEN 'pending'
			WHEN previous_hash IS NOT NULL AND previous_hash <> material_hash THEN 'pending'
			ELSE 'quiet'
		END
	FROM accepted`;

type FeedScanDeps = ScanDeps & { settings: CredentialImpactSettings };
type FeedScanResult = { scanned: number; failed: number };

async function readReports(
	binding: CredentialImpactBinding,
	token: string,
	options: ReturnType<typeof upstreamOptions>,
) {
	const { repository, repositoryId, projectionV2 } = binding;
	if (!projectionV2) {
		const { commit, projection } = await readCredentialImpactSource(
			repository,
			repositoryId,
			token,
			options,
		);
		const rows = await Promise.all(projection.incidents.map((incident) => reportRow(incident)));
		return { commit, rows };
	}

	const { commit, projection } = await readCredentialImpactSourceV2(
		repository,
		repositoryId,
		token,
		options,
	);
	const rows = await Promise.all(
		projection.incidents.map(
			({ incidentId, revision, observedAt, severity, state, nextAction, impact }) => {
				const mapping = projectionV2.get(incidentId);
				if (!mapping) throw new Error("Unmapped credential impact incident");
				return reportRow(
					{
						issue: mapping.issue,
						revision: mapping.legacyRevision + revision,
						observedAt,
						severity,
						state,
						nextAction,
						impact,
					},
					{ incidentId, revision, legacyRevision: mapping.legacyRevision },
				);
			},
		),
	);
	return { commit, rows };
}

/** Reads the one opted-in impact source. An absent incident never replaces the last accepted one. */
export async function scanCredentialImpactDue(
	{ db, settings }: FeedScanDeps,
	now = Date.now(),
): Promise<FeedScanResult> {
	const binding = credentialImpactBinding(settings);
	if (!binding) return { scanned: 0, failed: 0 };
	const started = performance.now();
	let feed: ClaimedFeed | null;
	try {
		feed = await claim(db, binding, now);
	} catch {
		return { scanned: 0, failed: 1 };
	}
	if (!feed) return { scanned: 0, failed: 0 };

	const args = fenceArgs(feed, binding, now);
	const finish = db.$client.prepare(release).bind(...args, now + FEED_INTERVAL_MS);
	try {
		const sealer = await sealerFor(settings, feed.organization_id);
		if (!isSealer(sealer)) throw new Error("Credential impact token cannot be opened");
		const token = await sealer.open(tokenPlace(feed.connection_id), feed.token_sealed);
		const { commit, rows } = await readReports(binding, token, upstreamOptions(settings));
		const payload = JSON.stringify(rows);
		if (performance.now() - started >= SCAN_LEASE_MS)
			throw new Error("Credential impact scan lease expired");
		const [, , released] = await db.$client.batch([
			db.$client.prepare(upsertFindings).bind(...args, now, payload),
			db.$client.prepare(insertRevisions).bind(...args, now, payload, commit),
			finish,
		]);
		return { scanned: released?.meta.changes ?? 0, failed: 0 };
	} catch {
		try {
			const released = await finish.run();
			return { scanned: released.meta.changes, failed: released.meta.changes };
		} catch {
			return { scanned: 0, failed: 1 };
		}
	}
}
