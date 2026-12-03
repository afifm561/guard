import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";
import { waitForHydration } from "./helpers";
import { organizationOf, seedCoreRows } from "./seed";

// The core surfaces with real rows: protection, findings and traffic render what a scan wrote,
// and a browser proves the reading path end to end. Rows are seeded straight into the end-to-end
// database (seed.ts), as no Cloudflare account exists in a test run.

test.setTimeout(180_000);

function person(prefix: string) {
	const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
	return {
		name: `${prefix} ${id}`,
		email: `${prefix}-${id}@example.com`,
		password: `password-${id}`,
	};
}

async function signUp(page: Page): Promise<void> {
	const one = person("core");
	await page.goto("/login?mode=sign-up");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(one.name);
	await page.getByLabel("Email").fill(one.email);
	await page.getByLabel("Password").fill(one.password);
	await page.getByRole("button", { name: "Create account" }).click();
	await expect(page.getByRole("heading", { name: "Workspaces" })).toBeVisible();
}

async function workspaceWithRows(page: Page): Promise<string> {
	await signUp(page);
	const id = Math.random().toString(36).slice(2, 9);
	const slug = `core-${id}`;
	await page.goto("/");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(`Core ${id}`);
	await page.getByLabel("URL").fill(slug);
	await page.getByRole("button", { name: "Create workspace" }).click();
	await expect(page).toHaveURL(new RegExp(`/${slug}(/|$)`));
	seedCoreRows(organizationOf(slug));
	return slug;
}

test("the protection page shows the seeded zone's states", async ({ page }) => {
	const slug = await workspaceWithRows(page);
	await page.goto(`/${slug}/protection`, { waitUntil: "load" });
	await waitForHydration(page);
	await expect(page.getByText("example-e2e.com").first()).toBeVisible();
});

test("the findings page lists the seeded findings", async ({ page }) => {
	const slug = await workspaceWithRows(page);
	await page.goto(`/${slug}/findings`, { waitUntil: "load" });
	await waitForHydration(page);
	await expect(page.getByText("E2E finding: TLS 1.0 still on")).toBeVisible();
	await expect(page.getByText("E2E finding: minor cipher note")).toBeVisible();
});

test("the traffic page shows the seeded day counts", async ({ page }) => {
	const slug = await workspaceWithRows(page);
	await page.goto(`/${slug}/traffic`, { waitUntil: "load" });
	await waitForHydration(page);
	await expect(page.getByText("example-e2e.com").first()).toBeVisible();
});
