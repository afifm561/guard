import {
	type Browser,
	type BrowserContext,
	type BrowserContextOptions,
	test as base,
	expect,
} from "@playwright/test";

/**
 * Better Auth limits sign-ups and sign-ins to a few per 10 seconds per client address, and
 * identifies the client by Cloudflare's `cf-connecting-ip` header. Every request in a local run
 * comes from one address, so tests that sign up in parallel would be throttled (429). Each
 * browser context therefore presents itself as a different client, as real people would.
 */
function clientHeaders(): Record<string, string> {
	const octet = () => Math.floor(Math.random() * 256);
	return { "cf-connecting-ip": `10.${octet()}.${octet()}.${1 + (octet() % 254)}` };
}

async function localBrowserContext(
	browser: Browser,
	baseURL: string | undefined,
	options: Pick<BrowserContextOptions, "extraHTTPHeaders" | "storageState" | "viewport">,
): Promise<BrowserContext> {
	const server = new URL(baseURL ?? "http://127.0.0.1:4762");
	if (server.protocol !== "http:" || server.hostname !== "127.0.0.1") {
		throw new Error("Guard browser tests require a loopback server");
	}
	const context = await browser.newContext({
		...options,
		baseURL: server.origin,
		extraHTTPHeaders: options.extraHTTPHeaders ?? clientHeaders(),
		serviceWorkers: "block",
	});
	try {
		// Only the exact loopback origin of the test server is reachable.
		await context.route(/./, (route) =>
			new URL(route.request().url()).origin === server.origin ? route.continue() : route.abort(),
		);
		return context;
	} catch (error) {
		await context.close();
		throw error;
	}
}

export async function withLocalBrowserContext(
	browser: Browser,
	baseURL: string | undefined,
	options: Pick<BrowserContextOptions, "extraHTTPHeaders" | "storageState" | "viewport">,
	use: (context: BrowserContext) => Promise<void>,
): Promise<void> {
	const context = await localBrowserContext(browser, baseURL, options);
	try {
		// A CSP refusal can leave a page looking right even though its scripts never ran.
		const refused: string[] = [];
		context.on("console", (message) => {
			if (message.text().includes("Content Security Policy")) refused.push(message.text());
		});
		await use(context);
		expect(refused).toEqual([]);
	} finally {
		await context.close();
	}
}

export const test = base.extend({
	// biome-ignore lint/correctness/noEmptyPattern: Playwright needs the pattern to see that no fixture is used
	extraHTTPHeaders: async ({}, use) => {
		await use(clientHeaders());
	},
	context: ({ browser, baseURL, extraHTTPHeaders, storageState }, use) =>
		withLocalBrowserContext(browser, baseURL, { extraHTTPHeaders, storageState }, use),
});

export { expect };

/** A second, separate browser: its own storage, cookies and client address. */
export function newBrowserContext(browser: Browser): Promise<BrowserContext> {
	return localBrowserContext(browser, undefined, {});
}
