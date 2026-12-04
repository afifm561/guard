import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { githubToken, origin, startWorld, type World } from "./connections-world";

// The first internal integration slice: a minimized Ops projection in the one authorized private
// repository, stored workspace-scoped, rendered as an impact email and deduplicated by version.

const PATH = ".gateweave/ops-incidents/SYNTHETIC-1.json";
const REPOSITORY = "acme/ops";
const TOKEN = githubToken(41);
const HINT = TOKEN.slice(-4);

const projection = (version = "2026-12-04T13:00:00Z+evidence-1", happened?: string) => ({
	format: "gateweave-ops-incident/v1",
	incident: "SYNTHETIC-1",
	version,
	severity: "critical",
	state: "confirmed",
	happened:
		happened ??
		"A Cloudflare credential exposed in Git history is still active. The mailbox-management tool contains that credential.",
	affectedServices: ["Ever Smile mailbox management", "The storefront was reachable when checked"],
	differentCredentials: ["Recent site runs", "Recent deployment runs"],
	unresolvedExposure: "Other consumers are still being checked.",
	nextAction: "Rotate the exposed credential and finish the consumer review.",
	observedAt: "2026-12-04T13:00:00Z",
	evidence: [
		{
			label: "Credential review",
			url: "https://github.com/gateweavehq/ops/security/evidence/synthetic-1",
		},
	],
	trackIssue: "https://track.gateweave.com/gateweave/issue/SYNTHETIC-1",
});

async function impactEmails(world: World, name = "owner") {
	return (await world.guard.emails()).filter(
		(email) => email.to === `${name}@example.com` && email.subject.includes("credential incident"),
	);
}

async function incidentRows(world: World) {
	const answer = await world.guard.db.prepare("SELECT * FROM ops_incident").all();
	return answer.results as Record<string, string | number | null>[];
}

async function deliveryRows(world: World) {
	const answer = await world.guard.db.prepare("SELECT * FROM ops_incident_delivery").all();
	return answer.results as Record<string, string | number | null>[];
}

async function incidentsApi(world: World, person = world.owner, slug = world.slug) {
	const response = await world.guard.fetch(`${origin}/api/incidents/${slug}`, {
		headers: person.headers,
	});
	return {
		status: response.status,
		body: (await response.json()) as {
			ok: boolean;
			incidents?: {
				incidentId: string;
				versionConflict: boolean;
				delivery: { outcome: string; accepted: number; failed: number } | null;
			}[];
		},
	};
}

async function worldWithIncident(isolates = 1) {
	const world = await startWorld({
		isolates,
		settings: { OPS_INCIDENT_REPOSITORY: REPOSITORY },
	});
	const member = await world.addMember("mia");
	const admin = await world.addMember("ada", "admin");
	const repository = world.upstream.addRepository(REPOSITORY, TOKEN, 4101, {
		[PATH]: JSON.stringify(projection()),
	});
	const { connection } = await world.connectGithub(REPOSITORY, TOKEN);
	return { world, member, admin, repository, connectionId: connection.id };
}

describe("an Ops credential incident projection", () => {
	let fixture: Awaited<ReturnType<typeof worldWithIncident>>;
	let world: World;

	beforeAll(async () => {
		fixture = await worldWithIncident();
		world = fixture.world;
	});
	afterAll(async () => {
		await world?.dispose();
	});

	it("is admitted workspace-scoped through the authenticated repository scan", async () => {
		const rows = await incidentRows(world);
		expect(rows).toHaveLength(1);
		expect(rows[0]).toMatchObject({
			organization_id: world.workspaceId,
			connection_id: fixture.connectionId,
			incident_id: "SYNTHETIC-1",
			severity: "critical",
			state: "confirmed",
			version_conflict_at: null,
		});
		expect(rows[0]?.material).not.toContain(TOKEN);
		expect(rows[0]?.material).not.toContain(HINT);

		const page = await incidentsApi(world);
		expect(page.status).toBe(200);
		expect(page.body.incidents?.[0]).toMatchObject({
			incidentId: "SYNTHETIC-1",
			versionConflict: false,
			delivery: null,
		});
		const stranger = await world.stranger("sam");
		expect((await incidentsApi(world, stranger)).status).toBe(404);
	});

	it("renders and sends the first confirmed critical ingest even though it was already known", async () => {
		await world.scanDue([fixture.connectionId]);
		const [email, ...more] = await impactEmails(world);
		expect(more).toEqual([]);
		expect(email?.subject).toBe(
			`${world.slug}: SYNTHETIC-1 credential incident update (critical, confirmed)`,
		);
		expect(email?.text).toContain("A Cloudflare credential exposed in Git history is still active");
		expect(email?.text).toContain("Verified affected services or consumers");
		expect(email?.text).toContain("Ever Smile mailbox management");
		expect(email?.text).toContain("Where a different credential was confirmed");
		expect(email?.text).toContain("Recent deployment runs");
		expect(email?.text).toContain("Unresolved exposure: Other consumers are still being checked.");
		expect(email?.text).toContain("Next action: Rotate the exposed credential");
		expect(email?.text).toContain("separate from service downtime");
		expect(email?.text).toContain(
			"Credential review: https://github.com/gateweavehq/ops/security/evidence/synthetic-1",
		);
		expect(email?.text).toContain(
			"Open SYNTHETIC-1 in Track: https://track.gateweave.com/gateweave/issue/SYNTHETIC-1",
		);
		expect(JSON.stringify(email)).not.toContain(TOKEN);
		expect(JSON.stringify(email)).not.toContain(HINT);

		// Existing recipient policy: owner/admin on, ordinary member off unless they opt in.
		expect(await impactEmails(world, "ada")).toHaveLength(1);
		expect(await impactEmails(world, "mia")).toEqual([]);
		expect(await deliveryRows(world)).toMatchObject([
			{ outcome: "accepted", recipients: 2, accepted: 2, failed: 0 },
		]);

		const page = await world.guard.fetch(`${origin}/${world.slug}/findings`, {
			headers: world.owner.headers,
		});
		const html = await page.text();
		expect(page.status).toBe(200);
		expect(html).toContain("Credential incidents");
		expect(html).toContain("Impact update delivered.");
		expect(html).not.toContain(TOKEN);
		expect(html).not.toContain(HINT);
	});

	it("deduplicates repeated input and material versions, with changed facts requiring a new version", async () => {
		await world.scanDue([fixture.connectionId]);
		expect(await impactEmails(world)).toHaveLength(1);

		// Same facts under the same version: the projection is reread, not retold.
		expect(await deliveryRows(world)).toHaveLength(1);

		// Changed facts under the same version are a conflict, not a silent replacement or notification.
		fixture.repository.lockfiles[PATH] = JSON.stringify(
			projection(
				"2026-12-04T13:00:00Z+evidence-1",
				"Changed facts without a new evidence revision.",
			),
		);
		await world.scanDue([fixture.connectionId]);
		expect(await impactEmails(world)).toHaveLength(1);
		const conflicted = await incidentsApi(world);
		expect(conflicted.body.incidents?.[0]?.versionConflict).toBe(true);

		// A new material version is one new email, deduplicated afterward.
		fixture.repository.lockfiles[PATH] = JSON.stringify(
			projection("2026-12-04T14:00:00Z+evidence-2"),
		);
		await world.scanDue([fixture.connectionId]);
		await world.scanDue([fixture.connectionId]);
		expect(await impactEmails(world)).toHaveLength(2);
		expect((await incidentsApi(world)).body.incidents?.[0]).toMatchObject({
			versionConflict: false,
			delivery: { outcome: "accepted", accepted: 2, failed: 0 },
		});
		expect(await deliveryRows(world)).toHaveLength(2);
	});

	it("surfaces ambiguous delivery without recipient addresses", async () => {
		await world.guard.db
			.prepare(
				"UPDATE ops_incident_delivery SET outcome = 'sending', claimed_at = claimed_at - 3600000, finished_at = NULL",
			)
			.run();
		const page = await incidentsApi(world);
		expect(page.body.incidents?.[0]?.delivery?.outcome).toBe("ambiguous");
		expect(JSON.stringify(page.body)).not.toContain("@example.com");
	});
});

describe("incident delivery failures", () => {
	it("records partial delivery as ambiguous and complete refusal as failed", async () => {
		const fixture = await worldWithIncident();
		const { world, repository, connectionId } = fixture;
		try {
			// One of the owner/admin pair is refused: some impact mail did leave, but not for everyone.
			await world.guard.failEmails(1);
			await world.scanDue([connectionId]);
			expect(await deliveryRows(world)).toMatchObject([
				{ outcome: "ambiguous", recipients: 2, accepted: 1, failed: 1 },
			]);

			// A new material version whose every recipient is refused is failed, and is not retried.
			repository.lockfiles[PATH] = JSON.stringify(projection("2026-12-04T15:00:00Z+evidence-2"));
			await world.guard.failEmails(2);
			await world.scanDue([connectionId]);
			await world.scanDue([connectionId]);
			expect(await deliveryRows(world)).toMatchObject([
				{ outcome: "ambiguous", recipients: 2, accepted: 1, failed: 1 },
				{ outcome: "failed", recipients: 2, accepted: 0, failed: 2 },
			]);
		} finally {
			await world.dispose();
		}
	});
});

describe("concurrent incident notification runs", () => {
	let world: World;

	beforeAll(async () => {
		const fixture = await worldWithIncident(2);
		world = fixture.world;
	});
	afterAll(async () => {
		await world?.dispose();
	});

	it("claim one material version once across isolates", async () => {
		await Promise.all([
			world.guard.runScheduled(0, "0 * * * *"),
			world.guard.runScheduled(1, "0 * * * *"),
		]);
		expect((await impactEmails(world)).length).toBeLessThanOrEqual(1);
		expect(await deliveryRows(world)).toHaveLength(1);
	});
});

describe("the incident source binding", () => {
	it("ignores projections without the setting, in another repository, or in a public one", async () => {
		for (const settings of [
			{},
			{ OPS_INCIDENT_REPOSITORY: "acme/other" },
			{ OPS_INCIDENT_REPOSITORY: REPOSITORY },
		] as Record<string, string>[]) {
			const world = await startWorld({ settings });
			try {
				world.upstream.addRepository(
					REPOSITORY,
					TOKEN,
					4103,
					{ [PATH]: JSON.stringify(projection()) },
					settings.OPS_INCIDENT_REPOSITORY === REPOSITORY ? { private: false } : {},
				);
				await world.connectGithub(REPOSITORY, TOKEN);
				expect(await incidentRows(world)).toEqual([]);
			} finally {
				await world.dispose();
			}
		}
	});
});

describe("a projection outside the defined shape", () => {
	it("is not admitted, and its sensitive-looking text is not stored", async () => {
		const world = await startWorld({ settings: { OPS_INCIDENT_REPOSITORY: REPOSITORY } });
		try {
			const bad = {
				...projection(),
				happened: `${["token", "x"].join("=")} owner@example.com 192.0.2.10`,
				rawProviderLog: "must not be accepted",
			};
			world.upstream.addRepository(REPOSITORY, TOKEN, 4102, {
				[PATH]: JSON.stringify(bad),
			});
			await world.connectGithub(REPOSITORY, TOKEN);
			expect(await incidentRows(world)).toEqual([]);
			expect(await impactEmails(world)).toEqual([]);
		} finally {
			await world.dispose();
		}
	});
});
