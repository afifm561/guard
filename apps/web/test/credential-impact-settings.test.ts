import { afterAll, beforeAll, expect, it } from "vitest";
import type { ConnectionView } from "../src/lib/connection-schemas";
import { githubToken, HOURLY, startWorld, type World } from "./connections-world";

const workspaceId = "credential-impact-pilot-workspace";
const slug = "credential-impact-pilot";
const settings = {
	CREDENTIAL_IMPACT_SOURCE: JSON.stringify({
		workspaceId,
		repositoryId: 72,
		repository: "acme/ops",
		componentLabels: { "site-deploy": "Site deployment" },
	}),
};

let world: World;
beforeAll(async () => {
	world = await startWorld({
		settings,
		scheduledClock: true,
		isolates: 2,
		ambiguousEmail: "uncertain-admin@example.com",
	});
	await world.guard.db.batch([
		world.guard.db
			.prepare("INSERT INTO organization (id, name, slug, created_at) VALUES (?1, ?2, ?3, ?4)")
			.bind(workspaceId, "Credential pilot", slug, Date.now()),
		world.guard.db
			.prepare(
				"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES (?1, ?2, ?3, 'owner', ?4)",
			)
			.bind(crypto.randomUUID(), workspaceId, world.owner.userId, Date.now()),
	]);
	world.upstream.addRepository("acme/ops", githubToken(1), 72);
	world.upstream.addRepository("acme/foreign", githubToken(2), 73);
});
afterAll(async () => world?.dispose());

async function connect(repository: string, token: string, space = slug) {
	const outcome = await world.act<{ connection: ConnectionView }>(
		world.owner,
		{ action: "connect-github", repository, token },
		space,
	);
	expect(outcome.status).toBe(200);
	return outcome.body.connection.id;
}

const lookup = () =>
	world.guard.db
		.prepare(
			"SELECT connection_id, binding_id, enabled_at, next_scan_at FROM credential_impact_feed WHERE organization_id = ?1",
		)
		.bind(workspaceId)
		.first<{
			connection_id: string;
			binding_id: string;
			enabled_at: number;
			next_scan_at: number;
		}>();

it("binds only the configured private-repository connection and rotates the opt-in fence", async () => {
	const correct = await connect("acme/ops", githubToken(1));
	const wrongRepository = await connect("acme/foreign", githubToken(2));
	const wrongWorkspace = await connect("acme/ops", githubToken(1), world.slug);
	const observed = world.upstream.seen.length;
	const change = (id: string, enabled: boolean, space = slug) =>
		world.act(world.owner, { action: "credential-impact", id, enabled }, space);

	const readSetting = async (id: string, space = slug) => {
		const page = await world.connections(world.owner, space);
		return page.body.connections.find((connection) => connection.id === id)?.credentialImpact;
	};
	const member = await world.stranger("credential-member");
	await world.guard.db
		.prepare(
			"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES (?1, ?2, ?3, 'member', ?4)",
		)
		.bind(crypto.randomUUID(), workspaceId, member.userId, Date.now())
		.run();
	expect(await lookup()).toBeNull();
	expect(await readSetting(correct)).toBe("off");
	expect(await readSetting(wrongRepository)).toBeUndefined();
	expect(await readSetting(wrongWorkspace, world.slug)).toBeUndefined();
	expect(
		(await world.act(member, { action: "credential-impact", id: correct, enabled: true }, slug))
			.status,
	).toBe(403);
	expect((await change(wrongRepository, true)).status).toBe(403);
	expect((await change(wrongWorkspace, true, world.slug)).status).toBe(403);
	expect((await change(wrongWorkspace, true)).status).toBe(404);
	expect(await lookup()).toBeNull();

	const enabled = await Promise.all([change(correct, true), change(correct, true)]);
	expect(enabled.map((answer) => answer.status)).toEqual([200, 200]);
	const first = await lookup();
	if (!first) throw new Error("Credential pilot binding was not stored");
	expect(first.connection_id).toBe(correct);
	expect(await readSetting(correct)).toBe("on");
	expect(first.next_scan_at).toBe(first.enabled_at);
	expect((await change(correct, true)).status).toBe(200);
	expect(await lookup()).toEqual(first);
	expect((await change(correct, false)).status).toBe(200);
	expect(await lookup()).toBeNull();
	expect(await readSetting(correct)).toBe("off");
	expect((await change(correct, true)).status).toBe(200);
	expect((await lookup())?.binding_id).not.toBe(first.binding_id);
	expect(world.upstream.seen).toHaveLength(observed);
});

it("runs the hourly private feed and sends each report only once, including a lost reply", async () => {
	const configured = await world.connections(world.owner, slug);
	const id =
		configured.body.connections.find(({ target }) => target === "acme/ops")?.id ??
		(await connect("acme/ops", githubToken(1)));
	const optIn = await world.act(
		world.owner,
		{ action: "credential-impact", id, enabled: true },
		slug,
	);
	expect(optIn.status).toBe(200);
	const uncertain = await world.stranger("uncertain-admin");
	const unverified = await world.stranger("unverified-admin");
	await world.guard.db.batch([
		world.guard.db
			.prepare(
				"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES (?1, ?2, ?3, 'admin', ?4)",
			)
			.bind(crypto.randomUUID(), workspaceId, unverified.userId, Date.now()),
		world.guard.db
			.prepare("UPDATE user SET email_verified = 1 WHERE id IN (?1, ?2)")
			.bind(world.owner.userId, uncertain.userId),
	]);
	await world.guard.db
		.prepare(
			"INSERT INTO member (id, organization_id, user_id, role, created_at) VALUES (?1, ?2, ?3, 'admin', ?4)",
		)
		.bind(crypto.randomUUID(), workspaceId, uncertain.userId, Date.now())
		.run();
	const repo = world.upstream.repositories.get("acme/ops");
	if (!repo) throw new Error("Missing fixture repository");
	const now = new Date(Date.now() + 60_000);
	if (now.getUTCDay() === 1) now.setUTCDate(now.getUTCDate() + 1);
	const hour = 60 * 60 * 1000;
	const projection = (revision: number, state: "active-exposure" | "resolved", at: number) =>
		JSON.stringify({
			version: 1,
			incidents: [
				{
					issue: "SEC-58",
					revision,
					severity: "critical",
					state,
					observedAt: new Date(at).toISOString(),
					nextAction: state === "resolved" ? "close" : "verify-consumers",
					impact: [{ component: "site-deploy", dependency: "unknown", health: "reachable" }],
				},
			],
		});
	const cron = (step: number, isolate = 0) =>
		world.guard.runScheduled(isolate, HOURLY, new Date(now.getTime() + step * hour));
	const reports = async () =>
		(await world.guard.emails()).filter(({ subject }) => subject.startsWith("Credential pilot: "));
	const delivery = () =>
		world.guard.db
			.prepare(
				"SELECT revision, state FROM credential_impact_delivery WHERE organization_id = ?1 ORDER BY revision, state",
			)
			.bind(workspaceId)
			.all<{ revision: number; state: string }>();
	repo.credentialImpact = projection(1, "active-exposure", now.getTime());
	await Promise.all([cron(0), cron(0, 1)]);
	const reads = world.upstream.seen.filter(({ path }) => path.startsWith("/repositories/72"));
	expect(reads.map(({ path }) => path)).toEqual([
		"/repositories/72",
		"/repositories/72/git/ref/heads/main",
		expect.stringContaining("/git/trees/"),
		expect.stringContaining("/git/blobs/"),
	]);
	const accepted = await world.guard.db
		.prepare(
			"SELECT revision, notice_state FROM credential_impact_revision WHERE organization_id = ?1",
		)
		.bind(workspaceId)
		.first();
	expect(accepted).toMatchObject({ revision: 1 });
	const first = await reports();
	expect(first.map(({ to }) => to).sort()).toEqual([
		"owner@example.com",
		"uncertain-admin@example.com",
	]);
	for (const email of first) {
		expect(email.subject).toContain("An exposed credential is still active");
		expect(email.text).toContain("Usage still being checked: Site deployment.");
		expect(email.text).toContain("Site deployment was reachable.");
		expect(email.text).not.toContain(githubToken(1));
	}
	expect((await delivery()).results).toEqual([
		{ revision: 1, state: "accepted" },
		{ revision: 1, state: "ambiguous" },
	]);
	await cron(1);
	expect(await reports()).toHaveLength(2);

	repo.credentialImpact = projection(2, "resolved", now.getTime() + 2 * hour);
	await Promise.all([cron(2), cron(2, 1)]);
	expect(
		(await reports()).filter(({ subject }) => subject.includes("has been resolved")),
	).toHaveLength(2);
	const closed = await world.guard.db
		.prepare(
			"SELECT resolved_at, track_issue_key FROM finding WHERE organization_id = ?1 AND source = 'credential-incident'",
		)
		.bind(workspaceId)
		.first<{ resolved_at: number; track_issue_key: string }>();
	expect(closed?.resolved_at).toBe(now.getTime() + 2 * hour);
	expect(closed?.track_issue_key).toBe("SEC-58");
	await cron(3);
	expect(await reports()).toHaveLength(4);
});
