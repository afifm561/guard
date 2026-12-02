import type { Page } from "@playwright/test";

/**
 * Waits until React has taken over a server-rendered page. Before that, a click on a submit
 * button is a plain form submission that reloads the page and throws away what was typed.
 */
export async function waitForHydration(page: Page): Promise<void> {
	await page.waitForFunction(() => {
		const main = document.querySelector("main");
		return Boolean(main && Object.keys(main).some((key) => key.startsWith("__reactProps")));
	});
}
