import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import { waitForHydration } from "./helpers";

// What a person or a screen reader meets on the way in and inside a workspace: the sign-in page,
// the workspace list and a workspace's start page, scanned for WCAG A and AA violations. Flows
// are covered by the other specs; this one holds the bar that keeps them reachable to everyone.

const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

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

test("the sign-in and sign-up pages meet WCAG A and AA", async ({ page }) => {
	await page.goto("/login", { waitUntil: "networkidle" });
	await waitForHydration(page);
	await accessible(page, "sign-in");
	await page.goto("/login?mode=sign-up", { waitUntil: "networkidle" });
	await waitForHydration(page);
	await accessible(page, "sign-up");
});

test("the workspace list meets WCAG A and AA", async ({ page }) => {
	await signUp(page);
	await page.goto("/", { waitUntil: "networkidle" });
	await waitForHydration(page);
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
	for (const [surface, path] of [
		["findings", "findings"],
		["settings", "settings"],
	] as const) {
		await page.goto(`/a11y-surfaces-${id}/${path}`, { waitUntil: "load" });
		await waitForHydration(page);
		await accessible(page, `workspace ${surface}`);
	}
});
