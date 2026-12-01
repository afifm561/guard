import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cloudflareToken, startWorld, type World } from "./connections-world";
import { ACCOUNT_ID } from "./upstreams";

const ROWS = 501;

async function seedFindings(world: World, connectionId: string) {
	const statements = [];
	for (let n = 0; n < ROWS; n++) {
		statements.push(
			world.guard.db
				.prepare(
					`INSERT INTO finding (id, organization_id, connection_id, fingerprint, source, severity, kind, subject, title, url, first_seen_at, last_seen_at, raised_at)
					VALUES (?1, ?2, ?3, ?4, 'cloudflare', 'low', 'dmarc', ?5, ?6, 'https://dash.cloudflare.com/', ?7, ?7, ?7)`,
				)
				.bind(
					`finding-${n}`,
					world.workspaceId,
					connectionId,
					`fingerprint-${n}`,
					`host-${n}.example`,
					`Finding ${n}`,
					n + 1,
				),
		);
	}
	for (let n = 0; n < statements.length; n += 50) {
		await world.guard.db.batch(statements.slice(n, n + 50));
	}
}

describe("paging findings", () => {
	let world: World;
	beforeAll(async () => {
		world = await startWorld();
		const token = cloudflareToken(1);
		world.upstream.addAccount(ACCOUNT_ID, token, []);
		const { connection } = await world.connectCloudflare(ACCOUNT_ID, token);
		await seedFindings(world, connection.id);
	});
	afterAll(async () => {
		await world?.dispose();
	});

	it("reaches findings past the first 500", async () => {
		const first = (await world.findings()).body;
		expect(first.total).toBe(ROWS);
		expect(first.findings).toHaveLength(500);
		expect(first.findings.some((finding) => finding.title === "Finding 0")).toBe(false);

		const second = (await world.findings("page=2")).body;
		expect(second.total).toBe(ROWS);
		expect(second.findings).toHaveLength(1);
		expect(second.findings[0]?.title).toBe("Finding 0");
		expect(second.seenAt).toBe(first.seenAt);

		const firstPage = await world.page(`/${world.slug}/findings`);
		expect(firstPage.status).toBe(200);
		expect(firstPage.text).toContain("Showing 1–500 of 501");
		expect(firstPage.text).toContain("Next");

		const filteredPage = await world.page(`/${world.slug}/findings?severity=low`);
		expect(filteredPage.text).toMatch(
			/href="[^"]*(severity=low[^"]*page=2|page=2[^"]*severity=low)[^"]*"/,
		);

		const secondPage = await world.page(`/${world.slug}/findings?page=2`);
		expect(secondPage.status).toBe(200);
		expect(secondPage.text).toContain("Showing 501–501 of 501");
		expect(secondPage.text).toContain("Finding 0");
		expect(secondPage.text).toContain("Previous");
		expect(secondPage.text).toContain("Page 2");
	});

	it("normalizes a page emptied by an ordinary dismissal, retaining the filters", async () => {
		const before = (await world.findings("page=2")).body;
		const only = before.findings[0];
		expect(only?.title).toBe("Finding 0");
		const dismissed = await world.changeFinding(world.owner, {
			action: "dismiss",
			id: only?.id ?? "",
			reason: "Accepted for this test",
		});
		expect(dismissed.body).toMatchObject({ ok: true });

		const normalized = (await world.findings("severity=low&page=2")).body;
		expect(normalized.total).toBe(ROWS - 1);
		expect(normalized.page).toBe(1);
		expect(normalized.findings).toHaveLength(500);

		const page = await world.page(`/${world.slug}/findings?severity=low&page=2`);
		expect(page.status).toBe(200);
		expect(page.text).toContain("500 found.");
		expect(page.text).not.toContain("No findings match.");
		expect(page.text).not.toContain("Page 2");
	});
});
