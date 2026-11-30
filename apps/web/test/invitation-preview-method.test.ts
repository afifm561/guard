import { afterAll, beforeAll, expect, it } from "vitest";
import { origin, startWorld, type World } from "./connections-world";
import { serverFnUrl } from "./server-fn-url";

let world: World;

beforeAll(async () => {
	world = await startWorld();
});

afterAll(async () => {
	await world?.dispose();
});

it("refuses a GET to the invitation preview server function", async () => {
	const response = await world.guard.fetch(`${serverFnUrl("previewInvitation")}?payload=x`, {
		headers: { "x-tsr-serverFn": "true", accept: "application/json", origin },
	});

	expect(response.status).not.toBe(200);
	expect(await response.text()).not.toContain("invitation");
});
