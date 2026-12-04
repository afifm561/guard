import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	type CredentialImpactBinding,
	changeCredentialImpactFeed,
} from "../connections/credential-impact-settings";
import { createDb, type Database } from "../db";
import { migratedD1 } from "../db/faulty-d1";
import { claimImpactNotices, noticeKey, sendableImpactNotices } from "./credential-impact";

const now = Date.UTC(2026, 11, 4, 12);
const workspace = "impact-workspace";
const connection = "impact-connection";
const issue = "SEC-58";
const recipient = { userId: "recipient", email: "recipient@example.test" };
const binding: CredentialImpactBinding = {
	workspaceId: workspace,
	repositoryId: 42,
	repository: { owner: "Owner", name: "ops" },
	componentLabels: new Map([["mail", "Mail"]]),
};
const settings = {
	CREDENTIAL_IMPACT_SOURCE: JSON.stringify({
		workspaceId: workspace,
		repositoryId: binding.repositoryId,
		repository: "Owner/ops",
		componentLabels: Object.fromEntries(binding.componentLabels),
	}),
};

let dispose: () => Promise<void>;
let d1: D1Database;
let db: Database;

function run(sql: string, ...values: Parameters<D1PreparedStatement["bind"]>) {
	return db.$client
		.prepare(sql)
		.bind(...values)
		.run();
}

function injectBeforeBatch(inject: () => Promise<unknown>) {
	let pending = true;
	return createDb(
		new Proxy(d1, {
			get(target, key) {
				const value: unknown = Reflect.get(target, key, target);
				if (typeof value !== "function") return value;
				if (key !== "batch") return value.bind(target);
				return async (statements: D1PreparedStatement[]) => {
					if (pending) {
						pending = false;
						await inject();
					}
					return target.batch(statements);
				};
			},
		}),
	);
}

function addRevision(revision: number, state: "active-exposure" | "resolved") {
	const report = {
		issue,
		revision,
		observedAt: "2026-12-04T11:30:00Z",
		severity: "critical",
		state,
		nextAction: state === "resolved" ? "close" : "verify-consumers",
		impact: [{ component: "mail", dependency: "unknown", health: "reachable" }],
	};
	return run(
		`INSERT INTO credential_impact_revision (organization_id, issue_key, revision, connection_id,
			source_commit, material_hash, report_json, accepted_at, notice_state)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending')`,
		workspace,
		issue,
		revision,
		connection,
		"a".repeat(40),
		state === "resolved" ? "c".repeat(64) : "b".repeat(64),
		JSON.stringify(report),
		now + revision,
	);
}

async function revisionStates() {
	return (
		await db.$client
			.prepare("SELECT revision, notice_state FROM credential_impact_revision ORDER BY revision")
			.all()
	).results;
}

async function deliveries() {
	return (
		await db.$client
			.prepare(
				"SELECT revision, recipient_user_id, state FROM credential_impact_delivery ORDER BY revision",
			)
			.all()
	).results;
}

function setEnabled(enabled: boolean, at = now) {
	return changeCredentialImpactFeed(db, settings, workspace, connection, enabled, at);
}

beforeEach(async () => {
	({ d1, dispose } = await migratedD1("credential-impact-notice-test"));
	db = createDb(d1);
	await run(
		"INSERT INTO organization (id, name, slug, created_at) VALUES (?1, 'Pilot', 'pilot', ?2)",
		workspace,
		now,
	);
	await run(
		"INSERT INTO user (id, name, email, email_verified) VALUES ('owner', 'Owner', 'owner@example.test', 1)",
	);
	await run(
		"INSERT INTO user (id, name, email, email_verified) VALUES (?1, 'Recipient', ?2, 1)",
		recipient.userId,
		recipient.email,
	);
	await run(
		"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES ('owner', ?1, 'owner', 'owner', ?2)",
		workspace,
		now,
	);
	await run(
		"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES ('admin', ?1, ?2, 'admin', ?3)",
		workspace,
		recipient.userId,
		now,
	);
	await run(
		`INSERT INTO connection (id, organization_id, kind, target, github_repository_id, name,
			token_sealed, token_hint, added_by, added_at, next_scan_at)
		VALUES (?1, ?2, 'github', 'owner/ops', ?3, 'Pilot', 'synthetic', 'test', 'owner', ?4, ?4)`,
		connection,
		workspace,
		binding.repositoryId,
		now,
	);
	await run(
		`INSERT INTO finding (id, organization_id, connection_id, fingerprint, source, severity, kind,
			subject, title, url, first_seen_at, last_seen_at, track_issue_key)
		VALUES ('impact-finding', ?1, ?2, 'credential-incident:SEC-58', 'credential-incident', 'critical',
			'credential-incident', ?3, 'Credential impact', 'https://example.test/issue', ?4, ?4, ?3)`,
		workspace,
		connection,
		issue,
		now,
	);
	expect(await setEnabled(true)).toBe(true);
	await addRevision(1, "active-exposure");
});

afterEach(async () => {
	await dispose();
});

describe("credential impact notice claim", () => {
	it("leaves a superseded selection unclaimed and picks the newer pending material next", async () => {
		const racing = injectBeforeBatch(() => addRevision(2, "resolved"));
		const before = await claimImpactNotices(racing, binding, [recipient.userId], now);
		expect(before.notices).toEqual([]);
		expect(before.claims).toEqual([]);
		expect(await deliveries()).toEqual([]);
		expect(await revisionStates()).toEqual([
			{ revision: 1, notice_state: "pending" },
			{ revision: 2, notice_state: "pending" },
		]);

		const after = await claimImpactNotices(racing, binding, [recipient.userId], now + 1);
		expect(after.notices.map(noticeKey)).toEqual([`${issue}/2`]);
		expect(after.claims).toEqual([
			{ issue_key: issue, revision: 2, recipient_user_id: recipient.userId },
		]);
		expect(await deliveries()).toEqual([
			{ revision: 2, recipient_user_id: recipient.userId, state: "claimed" },
		]);
		expect(await revisionStates()).toEqual([
			{ revision: 1, notice_state: "settled" },
			{ revision: 2, notice_state: "settled" },
		]);
	});

	it("creates no delivery when the selected recipient loses membership before claim", async () => {
		const snapshot = await db.$client
			.prepare("SELECT user_id FROM member WHERE id = 'admin'")
			.first<string>("user_id");
		expect(snapshot).toBe(recipient.userId);
		const racing = injectBeforeBatch(() => run("DELETE FROM member WHERE id = 'admin'"));
		const claimed = await claimImpactNotices(racing, binding, [recipient.userId], now);
		expect(claimed.claims).toEqual([]);
		expect(await deliveries()).toEqual([]);
		expect(await db.$client.prepare("SELECT 1 FROM member WHERE id = 'admin'").first()).toBeNull();
	});

	it("checks the current verified address and removes opted-out recipients before handoff", async () => {
		const { bindingId, notices, claims } = await claimImpactNotices(
			db,
			binding,
			[recipient.userId],
			now,
		);
		expect(claims).toEqual([
			{ issue_key: issue, revision: 1, recipient_user_id: recipient.userId },
		]);
		if (!bindingId) throw new Error("Missing feed binding");
		const sendable = (email: string) =>
			sendableImpactNotices(db, binding, bindingId, { ...recipient, email }, notices);
		const keys = new Set([`${issue}/1`]);
		expect(await sendable(recipient.email)).toEqual(keys);

		const changedEmail = "replacement@example.test";
		await run(
			"UPDATE user SET email = ?1, email_verified = 0 WHERE id = ?2",
			changedEmail,
			recipient.userId,
		);
		expect(await sendable(changedEmail)).toEqual(new Set());
		await run("UPDATE user SET email_verified = 1 WHERE id = ?1", recipient.userId);
		expect(await sendable(recipient.email)).toEqual(new Set());
		expect(await sendable(changedEmail)).toEqual(keys);
		await run(
			"INSERT INTO notification_preference (organization_id, user_id, alert_email) VALUES (?1, ?2, 0)",
			workspace,
			recipient.userId,
		);
		expect(await sendable(changedEmail)).toEqual(new Set());
	});

	it("settles pending notices on disable and does not replay them on re-enable", async () => {
		expect(await setEnabled(false)).toBe(true);
		expect(await revisionStates()).toEqual([{ revision: 1, notice_state: "settled" }]);
		expect(await setEnabled(true, now + 1)).toBe(true);
		const claimed = await claimImpactNotices(db, binding, [recipient.userId], now + 2);
		expect(claimed.notices).toEqual([]);
		expect(claimed.claims).toEqual([]);
		expect(await deliveries()).toEqual([]);
	});
});
