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
	const response = await page.goto(`/${slug}/protection`, { waitUntil: "load" });
	await waitForHydration(page);
	expect(response?.status(), "protection: status").toBe(200);
	await expect(page, "protection: the exact route").toHaveURL(new RegExp(`/${slug}/protection/?$`));
	await expect(
		page.getByRole("heading", { level: 1 }).first(),
		"protection: the intended page",
	).toContainText("Protection");
	// Beyond the zone's name: the states and contents the seeded scan rows wrote.
	await expect(page.getByText("example-e2e.com").first()).toBeVisible();
	await expect(page.getByText("Plan: free").first()).toBeVisible();
	// The seeded states themselves, not only the zone they belong to: rate limiting read
	// three rules with two enabled, and bot fight mode is on.
	await expect(page.getByText("3 rules, 2 on").first()).toBeVisible();
	await expect(page.getByText("Bot Fight Mode").first()).toBeVisible();
});

test("the findings page lists the seeded findings", async ({ page }) => {
	const slug = await workspaceWithRows(page);
	const response = await page.goto(`/${slug}/findings`, { waitUntil: "load" });
	await waitForHydration(page);
	expect(response?.status(), "findings: status").toBe(200);
	await expect(page, "findings: the exact route").toHaveURL(new RegExp(`/${slug}/findings/?$`));
	await expect(
		page.getByRole("heading", { level: 1 }).first(),
		"findings: the intended page",
	).toContainText("Findings");
	await expect(page.getByText("E2E finding: TLS 1.0 still on")).toBeVisible();
	await expect(page.getByText("E2E finding: minor cipher note")).toBeVisible();
});

test("the traffic page shows the seeded day counts", async ({ page }) => {
	const slug = await workspaceWithRows(page);
	const response = await page.goto(`/${slug}/traffic`, { waitUntil: "load" });
	await waitForHydration(page);
	expect(response?.status(), "traffic: status").toBe(200);
	await expect(page, "traffic: the exact route").toHaveURL(new RegExp(`/${slug}/traffic/?$`));
	await expect(
		page.getByRole("heading", { level: 1 }).first(),
		"traffic: the intended page",
	).toContainText("Traffic");
	await expect(page.getByText("example-e2e.com").first()).toBeVisible();
	// Beyond the zone's name: the chart of what the seeded counts make, with their totals.
	await expect(
		page.getByText(/Stopped or challenged requests per day/).first(),
		"traffic: the seeded chart",
	).toBeVisible();
	await expect(
		page.getByText(/\d+ in all, at most \d+ on/).first(),
		"traffic: the seeded totals",
	).toBeVisible();
});
