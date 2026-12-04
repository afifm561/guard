import { parseCredentialImpactProjection } from "@gateweave/guard-scan";
import {
	type CredentialImpactBinding,
	credentialImpactTarget,
} from "../connections/credential-impact-settings";
import type { Database } from "../db";
import type { Told } from "./emails";
import { ALERT_EVERY_MS, ALERT_LISTED } from "./rules";

export type DeliveryOutcome = "accepted" | "failed" | "ambiguous";

interface RevisionKey {
	issue_key: string;
	revision: number;
}

interface RecipientClaim extends RevisionKey {
	recipient_user_id: string;
}

interface PendingRevision extends RevisionKey {
	binding_id: string;
	report_json: string;
}

interface ImpactNotice extends RevisionKey {
	finding: Told;
}

const ALLOWED_FEED = `SELECT feed.binding_id FROM credential_impact_feed AS feed
	JOIN connection AS c ON c.id = feed.connection_id AND c.organization_id = feed.organization_id
	WHERE feed.organization_id = r.organization_id AND feed.connection_id = r.connection_id
	AND c.kind = 'github' AND c.github_repository_id = ?2 AND lower(c.target) = ?3`;

const NOT_DISMISSED = `EXISTS (SELECT 1 FROM finding AS f WHERE f.organization_id = r.organization_id
	AND f.connection_id = r.connection_id AND f.source = 'credential-incident'
	AND f.track_issue_key = r.issue_key AND f.dismissed_at IS NULL)`;

const LATEST_PENDING = `NOT EXISTS (SELECT 1 FROM credential_impact_revision AS newer
	WHERE newer.organization_id = r.organization_id AND newer.connection_id = r.connection_id
	AND newer.issue_key = r.issue_key AND newer.notice_state = 'pending' AND newer.revision > r.revision)`;
const ELIGIBLE_RECIPIENT = `u.email_verified = 1 AND (p.alert_email = 1
	OR (p.alert_email IS NULL AND m.role IN ('owner', 'admin')))`;

const picked = (parameter: 4 | 6) => `SELECT 1 FROM json_each(?${parameter}) AS pick
	WHERE json_extract(pick.value, '$.issue_key') = r.issue_key
	AND json_extract(pick.value, '$.revision') = r.revision`;

function scope(binding: CredentialImpactBinding) {
	return [binding.workspaceId, binding.repositoryId, credentialImpactTarget(binding)] as const;
}

export async function impactWorkspace(db: Database, binding: CredentialImpactBinding, now: number) {
	await db.$client
		.prepare(
			`UPDATE credential_impact_delivery SET state = 'ambiguous', settled_at = ?2
		 WHERE organization_id = ?1 AND state = 'claimed' AND claimed_at <= ?3`,
		)
		.bind(binding.workspaceId, now, now - ALERT_EVERY_MS)
		.run();
	const pending = await db.$client
		.prepare(
			`SELECT 1 FROM credential_impact_revision AS r WHERE r.organization_id = ?1
		 AND r.notice_state = 'pending' AND EXISTS (${ALLOWED_FEED}) AND ${NOT_DISMISSED} LIMIT 1`,
		)
		.bind(...scope(binding))
		.first();
	return pending ? binding.workspaceId : undefined;
}

function notice(row: PendingRevision, binding: CredentialImpactBinding): ImpactNotice {
	const payload = parseCredentialImpactProjection({
		version: 1,
		incidents: [JSON.parse(row.report_json)],
	});
	const [incident] = payload.incidents;
	if (!incident || incident.issue !== row.issue_key || incident.revision !== row.revision) {
		throw new Error("Credential impact notice did not match its saved version");
	}
	return {
		issue_key: row.issue_key,
		revision: row.revision,
		finding: {
			severity: incident.severity,
			title: "",
			subject: "",
			connection: "",
			credentialImpact: { incident, componentLabels: binding.componentLabels },
		},
	};
}

export async function claimImpactNotices(
	db: Database,
	binding: CredentialImpactBinding,
	recipients: readonly string[],
	now: number,
) {
	const { results } = await db.$client
		.prepare(
			`SELECT r.issue_key, r.revision, r.report_json, (${ALLOWED_FEED}) AS binding_id
		 FROM credential_impact_revision AS r WHERE r.organization_id = ?1
		 AND binding_id IS NOT NULL AND r.notice_state = 'pending' AND ${NOT_DISMISSED}
		 AND ${LATEST_PENDING}
		 ORDER BY r.accepted_at, r.issue_key LIMIT ${ALERT_LISTED}`,
		)
		.bind(...scope(binding))
		.all<PendingRevision>();
	const bindingId = results[0]?.binding_id;
	if (!bindingId) return { bindingId: undefined, notices: [], claims: [] };
	const notices = results.map((row) => notice(row, binding));
	const keys = JSON.stringify(notices.map(({ issue_key, revision }) => ({ issue_key, revision })));
	const active = `r.organization_id = ?1 AND r.notice_state = 'pending'
		 AND (${ALLOWED_FEED}) = ?5 AND ${NOT_DISMISSED}`;
	// Claim the actual recipient/version pairs before provider I/O. Both writes use the active feed fence.
	const [deliveries, settled] = await db.$client.batch<RecipientClaim | RevisionKey>([
		db.$client
			.prepare(
				`INSERT INTO credential_impact_delivery (organization_id, issue_key, revision, recipient_user_id, state, claimed_at)
			 SELECT r.organization_id, r.issue_key, r.revision, users.value, 'claimed', ?7
			 FROM credential_impact_revision AS r CROSS JOIN json_each(?6) AS users
			 JOIN member AS m ON m.organization_id = r.organization_id AND m.user_id = users.value
			 JOIN user AS u ON u.id = m.user_id
			 LEFT JOIN notification_preference AS p ON p.organization_id = m.organization_id AND p.user_id = m.user_id
			 WHERE ${active} AND ${LATEST_PENDING} AND ${ELIGIBLE_RECIPIENT} AND EXISTS (${picked(4)})
			 ON CONFLICT DO NOTHING RETURNING issue_key, revision, recipient_user_id`,
			)
			.bind(...scope(binding), keys, bindingId, JSON.stringify(recipients), now),
		db.$client
			.prepare(
				`WITH selected AS MATERIALIZED (
			   SELECT r.issue_key, r.revision FROM credential_impact_revision AS r
			   WHERE ${active} AND ${LATEST_PENDING} AND EXISTS (${picked(4)})
			 ) UPDATE credential_impact_revision AS r SET notice_state = 'settled'
			 WHERE ${active} AND EXISTS (SELECT 1 FROM selected
			 WHERE selected.issue_key = r.issue_key AND r.revision <= selected.revision)
			 RETURNING issue_key, revision`,
			)
			.bind(...scope(binding), keys, bindingId),
	]);
	if (!deliveries || !settled) throw new Error("Credential impact alert claim was not recorded");
	const settledKeys = new Set(settled.results.map(noticeKey));
	const claims = deliveries.results.filter(
		(row): row is RecipientClaim => "recipient_user_id" in row,
	);
	return { bindingId, notices: notices.filter((item) => settledKeys.has(noticeKey(item))), claims };
}

export function noticeKey({ issue_key, revision }: RevisionKey) {
	return `${issue_key}/${revision}`;
}

/** Recheck the membership, address, binding and current facts just before handing mail off. */
export async function sendableImpactNotices(
	db: Database,
	binding: CredentialImpactBinding,
	bindingId: string,
	recipient: { userId: string; email: string },
	notices: readonly RevisionKey[],
): Promise<Set<string>> {
	const { results } = await db.$client
		.prepare(
			`SELECT r.issue_key, r.revision FROM credential_impact_revision AS r
		 JOIN member AS m ON m.organization_id = r.organization_id AND m.user_id = ?6
		 JOIN user AS u ON u.id = m.user_id AND u.email = ?7
		 LEFT JOIN notification_preference AS p ON p.organization_id = m.organization_id AND p.user_id = m.user_id
		 WHERE r.organization_id = ?1 AND (${ALLOWED_FEED}) = ?5
		 AND ${NOT_DISMISSED} AND ${ELIGIBLE_RECIPIENT} AND EXISTS (${picked(4)})
		 AND NOT EXISTS (SELECT 1 FROM credential_impact_revision AS newer
		 WHERE newer.organization_id = r.organization_id AND newer.connection_id = r.connection_id
		 AND newer.issue_key = r.issue_key AND newer.revision > r.revision AND newer.material_hash <> r.material_hash)`,
		)
		.bind(
			...scope(binding),
			JSON.stringify(notices.map(({ issue_key, revision }) => ({ issue_key, revision }))),
			bindingId,
			recipient.userId,
			recipient.email,
		)
		.all<RevisionKey>();
	return new Set(results.map(noticeKey));
}

export async function settleImpactDelivery(
	db: Database,
	workspaceId: string,
	userId: string,
	delivered: readonly RevisionKey[],
	claimedAt: number,
	outcome: DeliveryOutcome,
) {
	await db.$client
		.prepare(
			`UPDATE credential_impact_delivery AS r SET state = ?1, settled_at = ?2
		 WHERE r.organization_id = ?3 AND r.recipient_user_id = ?4 AND r.claimed_at = ?5
		 AND r.state IN ('claimed', 'ambiguous') AND EXISTS (${picked(6)})`,
		)
		.bind(outcome, Date.now(), workspaceId, userId, claimedAt, JSON.stringify(delivered))
		.run();
}

export function impactDeliveryError(error: unknown): DeliveryOutcome {
	return error instanceof Error && "code" in error && error.code === "E_RECIPIENT_SUPPRESSED"
		? "failed"
		: "ambiguous";
}
