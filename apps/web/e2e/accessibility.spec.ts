import AxeBuilder from "@axe-core/playwright";
import type { Browser, BrowserContextOptions, Page } from "@playwright/test";
import { expect, test, withLocalBrowserContext } from "./fixtures";
import { waitForHydration } from "./helpers";

const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const viewports = [
	["desktop", { width: 1280, height: 800 }],
	["phone", { width: 390, height: 844 }],
] as const;

test.setTimeout(180_000);

type Surface = {
	path: string;
	finalPath?: string;
	heading: string;
	subheading?: string;
};

async function scanBothWidths(
	browser: Browser,
	baseURL: string,
	surfaces: Surface[],
	storageState?: BrowserContextOptions["storageState"],
): Promise<void> {
	for (const [label, viewport] of viewports) {
		await withLocalBrowserContext(browser, baseURL, { viewport, storageState }, async (context) => {
			const page = await context.newPage();
			for (const { path, finalPath = path, heading, subheading } of surfaces) {
				const state = `${heading} (${label})`;
				const url = new URL(finalPath, baseURL).href;
				const response = await page.goto(path, { waitUntil: "load" });
				expect(response?.status(), `${state}: status`).toBe(200);
				expect(response?.url(), `${state}: document URL`).toBe(url);
				await waitForHydration(page);
				await expect(page, `${state}: final URL`).toHaveURL(url);

				const h1 = page.locator("h1");
				await expect(h1, `${state}: unique H1`).toHaveCount(1);
				await expect(h1, `${state}: exact H1`).toHaveText(heading);
				await expect(h1).toBeVisible();
				if (subheading) {
					await expect(
						page.getByRole("heading", { level: 2, name: subheading, exact: true }),
					).toBeVisible();
				}

				const result = await new AxeBuilder({ page }).withTags(tags).analyze();
				expect(
					result.violations,
					`${state}: ${JSON.stringify(result.violations, null, 2)}`,
				).toEqual([]);
			}
		});
	}
}

async function signUp(page: Page, id: string): Promise<void> {
	await page.goto("/login?mode=sign-up");
	await waitForHydration(page);
	await page.getByLabel("Name").fill(`A11y ${id}`);
	await page.getByLabel("Email").fill(`a11y-${id}@example.com`);
	await page.getByLabel("Password").fill(`password-${id}`);
	await page.getByRole("button", { name: "Create account" }).click();
	await expect(page.getByRole("heading", { name: "Workspaces", exact: true })).toBeVisible();
}

test("the sign-in and sign-up pages meet WCAG A and AA", async ({ browser, baseURL }) => {
	if (!baseURL) throw new Error("An E2E base URL is required");
	await scanBothWidths(browser, baseURL, [
		{ path: "/login", heading: "Sign in to Gateweave Guard" },
		{ path: "/login?mode=sign-up", heading: "Create your account" },
	]);
});

test("the workspace list, findings and settings meet WCAG A and AA", async ({
	browser,
	baseURL,
	page,
}) => {
	if (!baseURL) throw new Error("An E2E base URL is required");
	const id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
	const slug = `a11y-${id}`;
	await signUp(page, id);
	await waitForHydration(page);
	await page.getByLabel("Name").fill(`A11y ${id}`);
	await page.getByLabel("URL").fill(slug);
	await page.getByRole("button", { name: "Create workspace" }).click();
	await expect(page).toHaveURL(new URL(`/${slug}/findings`, baseURL).href);

	const storageState = await page.context().storageState();
	await scanBothWidths(
		browser,
		baseURL,
		[
			{ path: "/", heading: "Workspaces" },
			{ path: `/${slug}`, finalPath: `/${slug}/findings`, heading: "Findings" },
			{
				path: `/${slug}/settings`,
				finalPath: `/${slug}/settings/members`,
				heading: "Settings",
				subheading: "Members 1",
			},
		],
		storageState,
	);
});
