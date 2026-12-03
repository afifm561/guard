import { expect, newBrowserContext, test } from "./fixtures";
import { waitForHydration } from "./helpers";

interface Person {
	name: string;
	email: string;
	password: string;
}

function person(prefix: string): Person {
	const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
	return {
		name: `${prefix} ${id}`,
		email: `${prefix}-${id}@example.com`,
		password: `password-${id}`,
	};
}

async function signUp(page: import("@playwright/test").Page, person: Person): Promise<void> {
	await page.goto("/login?mode=sign-up");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(person.name);
	await page.getByLabel("Email").fill(person.email);
	await page.getByLabel("Password").fill(person.password);
	await page.getByRole("button", { name: "Create account" }).click();
	await expect(page.getByRole("heading", { name: "Workspaces" })).toBeVisible();
}

async function createWorkspace(
	page: import("@playwright/test").Page,
	name: string,
	slug: string,
): Promise<void> {
	await page.goto("/");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(name);
	await page.getByLabel("URL").fill(slug);
	await page.getByRole("button", { name: "Create workspace" }).click();
	await expect(page).toHaveURL(new RegExp(`/${slug}(/|$)`));
}

async function createInvitation(
	page: import("@playwright/test").Page,
	slug: string,
	email: string,
): Promise<string> {
	await page.goto(`/${slug}/settings/members`);
	await waitForHydration(page);
	await page.getByLabel("Email address").fill(email);
	await page.getByRole("button", { name: "Create invite link" }).click();
	return page.getByLabel("Invite link").inputValue();
}

test("someone joins by an invitation", async ({ page, browser }) => {
	const owner = person("owner");
	const guest = person("guest");
	const id = Math.random().toString(36).slice(2, 9);
	const workspace = { name: `Invitation ${id}`, slug: `invitation-${id}` };
	await signUp(page, owner);
	await createWorkspace(page, workspace.name, workspace.slug);
	const invitation = await createInvitation(page, workspace.slug, guest.email);
	expect(invitation).toContain("/invite#");
	const invitationId = decodeURIComponent(new URL(invitation).hash.slice(1));

	const guestContext = await newBrowserContext(browser);
	try {
		const guestPage = await guestContext.newPage();
		const requestUrls: string[] = [];
		guestPage.on("request", (request) => requestUrls.push(request.url()));
		await guestPage.goto(invitation);
		await waitForHydration(guestPage);
		const flow = new URL(guestPage.url()).searchParams.get("flow");
		expect(flow).toBeTruthy();
		await guestPage.getByRole("link", { name: "Create an account" }).click();
		await waitForHydration(guestPage);
		await guestPage.getByLabel("Name").fill(guest.name);
		await guestPage.getByLabel("Password").fill(guest.password);
		await guestPage.getByRole("button", { name: "Create account" }).click();
		const join = guestPage.getByRole("button", { name: `Join ${workspace.name}` });
		await expect(join).toBeEnabled();
		expect(new URL(guestPage.url()).searchParams.get("flow")).toBe(flow);
		await join.click();
		await expect(guestPage).toHaveURL(new RegExp(`/${workspace.slug}(/|$)`));
		expect(requestUrls.some((url) => url.includes(invitationId))).toBe(false);
		expect(
			await guestPage.evaluate(() =>
				Object.keys(localStorage).filter((key) => key.includes("pendingInvitation")),
			),
		).toEqual([]);
	} finally {
		await guestContext.close();
	}
});

test("parallel invitation handoffs stay with their own flow", async ({ page, browser }) => {
	const owner = person("owner");
	const firstGuest = person("first-guest");
	const secondGuest = person("second-guest");
	const id = Math.random().toString(36).slice(2, 9);
	const first = { name: `First ${id}`, slug: `first-${id}` };
	const second = { name: `Second ${id}`, slug: `second-${id}` };
	await signUp(page, owner);
	await createWorkspace(page, first.name, first.slug);
	const firstInvitation = await createInvitation(page, first.slug, firstGuest.email);
	await createWorkspace(page, second.name, second.slug);
	const secondInvitation = await createInvitation(page, second.slug, secondGuest.email);

	const guestContext = await newBrowserContext(browser);
	try {
		const firstPage = await guestContext.newPage();
		await firstPage.goto(firstInvitation);
		await waitForHydration(firstPage);
		await expect(firstPage.getByText(firstGuest.email, { exact: true })).toBeVisible();
		await expect(firstPage.getByRole("heading", { name: `Join ${first.name}` })).toBeVisible();

		const secondPage = await guestContext.newPage();
		await secondPage.goto(secondInvitation);
		await waitForHydration(secondPage);
		await expect(secondPage.getByText(secondGuest.email, { exact: true })).toBeVisible();
		await expect(secondPage.getByRole("heading", { name: `Join ${second.name}` })).toBeVisible();

		const firstFlow = new URL(firstPage.url()).searchParams.get("flow");
		const secondFlow = new URL(secondPage.url()).searchParams.get("flow");
		expect(firstFlow).toBeTruthy();
		expect(secondFlow).toBeTruthy();
		expect(firstFlow).not.toBe(secondFlow);

		await firstPage.reload();
		await waitForHydration(firstPage);
		await expect(firstPage.getByText(firstGuest.email, { exact: true })).toBeVisible();
		await expect(firstPage.getByRole("heading", { name: `Join ${first.name}` })).toBeVisible();
		expect(
			await firstPage.evaluate(() =>
				Object.keys(localStorage).filter((key) => key.includes("pendingInvitation")),
			),
		).toHaveLength(2);
	} finally {
		await guestContext.close();
	}
});

test("a browser without storage shows the handoff warning", async ({ page, browser }) => {
	const owner = person("owner");
	const guest = person("guest");
	const id = Math.random().toString(36).slice(2, 9);
	const workspace = { name: `Storage ${id}`, slug: `storage-${id}` };
	await signUp(page, owner);
	await createWorkspace(page, workspace.name, workspace.slug);
	const invitation = await createInvitation(page, workspace.slug, guest.email);

	const guestContext = await newBrowserContext(browser);
	try {
		await guestContext.addInitScript(() => {
			Object.defineProperty(window, "localStorage", {
				get() {
					throw new Error("storage blocked");
				},
			});
		});
		const guestPage = await guestContext.newPage();
		await guestPage.goto(invitation);
		await waitForHydration(guestPage);
		await expect(guestPage.getByRole("heading", { name: `Join ${workspace.name}` })).toBeVisible();
		await expect(guestPage.getByText("could not keep the invitation")).toBeVisible();
	} finally {
		await guestContext.close();
	}
});

test("removing a replaced invitation fragment preserves history state", async ({
	page,
	browser,
}) => {
	const owner = person("owner");
	const guest = person("guest");
	const id = Math.random().toString(36).slice(2, 9);
	const workspace = { name: `History ${id}`, slug: `history-${id}` };
	await signUp(page, owner);
	await createWorkspace(page, workspace.name, workspace.slug);
	const invitation = await createInvitation(page, workspace.slug, guest.email);

	const guestContext = await newBrowserContext(browser);
	try {
		const guestPage = await guestContext.newPage();
		await guestPage.goto(invitation);
		await waitForHydration(guestPage);
		await expect(guestPage.getByRole("heading", { name: `Join ${workspace.name}` })).toBeVisible();

		await guestPage.evaluate(() => {
			const url = new URL(window.location.href);
			url.hash = "missing-invitation";
			window.history.replaceState({ invitationTest: "kept" }, "", url);
			window.dispatchEvent(new HashChangeEvent("hashchange"));
		});
		await expect(
			guestPage.getByRole("heading", { name: "This invitation is no longer valid" }),
		).toBeVisible();
		expect(await guestPage.evaluate(() => window.history.state)).toEqual({
			invitationTest: "kept",
		});
	} finally {
		await guestContext.close();
	}
});
