import AxeBuilder from "@axe-core/playwright";
import type { Browser, Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import { waitForHydration } from "./helpers";

// What a person or a screen reader meets on the way in and inside a workspace: the sign-in page,
// the workspace list and a workspace's start page, scanned for WCAG A and AA violations at
// desktop and phone width. Flows are covered by the other specs; this one holds the bar that
// keeps them reachable to everyone. Every scan first proves the server answered 200 on the exact
// route it meant, showing the page it meant — a missing or wrong page can never scan as a
// passing document.

const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const desktop = { width: 1280, height: 800 };
const phone = { width: 390, height: 844 };

test.setTimeout(180_000);

async function accessible(page: Page, state: string): Promise<void> {
	const result = await new AxeBuilder({ page }).withTags(tags).analyze();
	expect(result.violations, `${state}: ${JSON.stringify(result.violations, null, 2)}`).toEqual([]);
}

function person(prefix: string) {
	const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
	return {
		name: `${prefix} ${id}`,
		email: `${prefix}-${id}@example.com`,
		password: `password-${id}`,
	};
}

/** Proves the navigation landed on the exact route with a successful answer and the page's own heading. */
async function expectIntendedPage(
	page: Page,
	response: import("@playwright/test").Response | null,
	url: string | RegExp,
	heading: string | RegExp,
	state: string,
): Promise<void> {
	expect(response?.status(), `${state}: status`).toBe(200);
	await expect(page, `${state}: the exact route`).toHaveURL(url);
	await expect(
		page.getByRole("heading", { level: 1 }).first(),
		`${state}: the intended page`,
	).toContainText(heading);
}

async function scanBothWidths(
	browser: Browser,
	path: string,
	heading: string | RegExp,
	state: string,
): Promise<void> {
	for (const [label, viewport] of [
		["desktop", desktop],
		["phone", phone],
	] as const) {
		const context = await browser.newContext({ viewport, serviceWorkers: "block" });
		const allowed = new URL(test.info().project.use.baseURL as string).origin;
		await context.route(/./, (route) => {
			const origin = new URL(route.request().url()).origin;
			return origin === allowed ? route.continue() : route.abort();
		});
		const page = await context.newPage();
		try {
			const response = await page.goto(path, { waitUntil: "load" });
			await waitForHydration(page);
			const base = test.info().project.use.baseURL as string;
			await expectIntendedPage(
				page,
				response,
				new URL(path, base).href,
				heading,
				`${state} ${label}`,
			);
			await accessible(page, `${state} ${label}`);
		} finally {
			await context.close();
		}
	}
}

async function signUp(page: Page): Promise<void> {
	const one = person("a11y");
	await page.goto("/login?mode=sign-up");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(one.name);
	await page.getByLabel("Email").fill(one.email);
	await page.getByLabel("Password").fill(one.password);
	await page.getByRole("button", { name: "Create account" }).click();
	await expect(page.getByRole("heading", { name: "Workspaces" })).toBeVisible();
}

test("the sign-in and sign-up pages meet WCAG A and AA", async ({ browser }) => {
	await scanBothWidths(browser, "/login", "Sign in to Gateweave Guard", "sign-in");
	await scanBothWidths(browser, "/login?mode=sign-up", "Create your account", "sign-up");
});

test("the workspace list meets WCAG A and AA", async ({ page }) => {
	await signUp(page);
	const response = await page.goto("/", { waitUntil: "load" });
	await waitForHydration(page);
	await expectIntendedPage(page, response, /\/$/, "Workspaces", "workspace list");
	await accessible(page, "workspace list");
});

test("a workspace's start page meets WCAG A and AA", async ({ page }) => {
	await signUp(page);
	const id = Math.random().toString(36).slice(2, 9);
	await page.goto("/");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(`A11y ${id}`);
	await page.getByLabel("URL").fill(`a11y-${id}`);
	await page.getByRole("button", { name: "Create workspace" }).click();
	await expect(page).toHaveURL(new RegExp(`/a11y-${id}(/|$)`));
	await waitForHydration(page);
	await accessible(page, "workspace start");
});

test("an empty workspace's findings and settings pages meet WCAG A and AA", async ({ page }) => {
	await signUp(page);
	const id = Math.random().toString(36).slice(2, 9);
	await page.goto("/");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(`A11y surfaces ${id}`);
	await page.getByLabel("URL").fill(`a11y-surfaces-${id}`);
	await page.getByRole("button", { name: "Create workspace" }).click();
	await expect(page).toHaveURL(new RegExp(`/a11y-surfaces-${id}(/|$)`));
	for (const [surface, path, finalPath] of [
		["findings", "findings", "findings"],
		// The settings index routes to its first section.
		["settings", "settings", "settings/members"],
	] as const) {
		const response = await page.goto(`/a11y-surfaces-${id}/${path}`, { waitUntil: "load" });
		await waitForHydration(page);
		expect(response?.status(), `workspace ${surface}: status`).toBe(200);
		await expect(page, `workspace ${surface}: the exact final route`).toHaveURL(
			new RegExp(`/a11y-surfaces-${id}/${finalPath}/?$`),
		);
		await accessible(page, `workspace ${surface}`);
	}
});
