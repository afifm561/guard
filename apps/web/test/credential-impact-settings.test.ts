import { afterAll, beforeAll, expect, it } from "vitest";
import type { ConnectionView } from "../src/lib/connection-schemas";
import { githubToken, startWorld, type World } from "./connections-world";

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
	world = await startWorld({ settings });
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
