import { afterEach, describe, expect, it, vi } from "vitest";
import { UpstreamError } from "../src/errors";
import {
	branchHead,
	getRepository,
	listLockfiles,
	MAX_LOCKFILE_BYTES,
	parseRepositoryName,
	readBlob,
	readCredentialImpactSource,
	readCredentialImpactSourceV2,
} from "../src/github";
import { fakeFetch, json } from "./fake-fetch";

const REPO = { owner: "acme", name: "shop" };
const TOKEN = "github_pat_test";
const COMMIT = "a".repeat(40);

afterEach(() => {
	vi.useRealTimers();
});

describe("parseRepositoryName", () => {
	it("reads owner/name and github.com links", () => {
		expect(parseRepositoryName("acme/shop")).toEqual(REPO);
		expect(parseRepositoryName(" https://github.com/acme/shop.git ")).toEqual(REPO);
		expect(parseRepositoryName("https://github.com/acme/shop/")).toEqual(REPO);
	});

	it("turns down anything else", () => {
		for (const input of [
			"acme",
			"acme/shop/tree/main",
			"acme/..",
			"-acme/shop",
			"https://gitlab.com/acme/shop",
			"acme/sh op",
		]) {
			expect(parseRepositoryName(input), input).toBeNull();
		}
	});
});

describe("getRepository", () => {
	it("reads the default branch with GitHub's headers", async () => {
		const { fetch, requests } = fakeFetch(() =>
			json({
				id: 42,
				name: "shop",
				owner: { login: "acme" },
				default_branch: "main",
				private: true,
			}),
		);
		expect(await getRepository(REPO, TOKEN, { fetch })).toEqual({
			id: 42,
			owner: "acme",
			name: "shop",
			defaultBranch: "main",
			private: true,
			archived: false,
		});
		const headers = requests[0]?.headers;
		expect(requests[0]?.url).toBe("https://api.github.com/repos/acme/shop");
		expect(headers?.get("authorization")).toBe(`Bearer ${TOKEN}`);
		expect(headers?.get("x-github-api-version")).toBe("2022-11-28");
		expect(headers?.get("user-agent")).toBe("Gateweave Guard");
	});

	it("tells a spent rate limit from a missing permission", async () => {
		vi.useFakeTimers({ now: 1_800_000_000_000 });
		const limited = fakeFetch(
			() =>
				new Response(null, {
					status: 403,
					headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1800000120" },
				}),
		);
		await expect(getRepository(REPO, TOKEN, limited)).rejects.toMatchObject({
			failure: "rate_limited",
			retryAfterSeconds: 120,
		});

		const forbidden = fakeFetch(() => new Response(null, { status: 403 }));
		await expect(getRepository(REPO, TOKEN, forbidden)).rejects.toMatchObject({
			failure: "forbidden",
		});

		const missing = fakeFetch(() => new Response(null, { status: 404 }));
		await expect(getRepository(REPO, TOKEN, missing)).rejects.toMatchObject({
			failure: "not_found",
		});
	});
});

describe("branchHead", () => {
	it("keeps the slashes of a branch name in the ref's path", async () => {
		const { fetch, requests } = fakeFetch(() => json({ object: { sha: COMMIT, type: "commit" } }));
		expect(await branchHead(REPO, "release/v1 #2", TOKEN, { fetch })).toBe(COMMIT);
		expect(requests[0]?.url).toBe(
			"https://api.github.com/repos/acme/shop/git/ref/heads/release/v1%20%232",
		);
	});
});

describe("listLockfiles", () => {
	it("lists the lockfiles outside node_modules and sets aside ones too large to read", async () => {
		const { fetch, requests } = fakeFetch(() =>
			json({
				sha: COMMIT,
				truncated: true,
				tree: [
					{ path: "pnpm-lock.yaml", type: "blob", sha: "b".repeat(40), size: 1000 },
					{ path: "apps/legacy/package-lock.json", type: "blob", sha: "c".repeat(40), size: 2000 },
					{
						path: "vendor/node_modules/x/package-lock.json",
						type: "blob",
						sha: "d".repeat(40),
						size: 3,
					},
					{
						path: "huge/package-lock.json",
						type: "blob",
						sha: "e".repeat(40),
						size: MAX_LOCKFILE_BYTES + 1,
					},
					{ path: "package.json", type: "blob", sha: "f".repeat(40), size: 10 },
					{ path: "pnpm-lock.yaml.d", type: "tree", sha: "0".repeat(40) },
				],
			}),
		);
		const list = await listLockfiles(REPO, COMMIT, TOKEN, { fetch });
		expect(requests[0]?.url).toBe(
			`https://api.github.com/repos/acme/shop/git/trees/${COMMIT}?recursive=1`,
		);
		expect(list.lockfiles.map((entry) => [entry.path, entry.format])).toEqual([
			["apps/legacy/package-lock.json", "npm"],
			["pnpm-lock.yaml", "pnpm"],
		]);
		expect(list.tooLarge.map((entry) => entry.path)).toEqual(["huge/package-lock.json"]);
		expect(list.truncated).toBe(true);
	});

	it("sends nothing for a commit id that is not one", async () => {
		const { fetch, requests } = fakeFetch(() => json({}));
		await expect(listLockfiles(REPO, "main", TOKEN, { fetch })).rejects.toMatchObject({
			failure: "not_found",
		});
		expect(requests).toHaveLength(0);
	});
});

describe("readBlob", () => {
	it("asks for the raw file", async () => {
		const { fetch, requests } = fakeFetch(() => new Response("lockfileVersion: '9.0'\n"));
		expect(await readBlob(REPO, "b".repeat(40), TOKEN, { fetch })).toBe("lockfileVersion: '9.0'\n");
		expect(requests[0]?.headers.get("accept")).toBe("application/vnd.github.raw+json");
	});
});

const SOURCE_ID = 42;
const SOURCE = `/repositories/${SOURCE_ID}`;
const SHA = "f".repeat(40);
const MAX_SOURCE_BYTES = 64 * 1024;
const EMPTY_PROJECTION = { version: 1, incidents: [] };
const EMPTY_JSON = JSON.stringify(EMPTY_PROJECTION);
const SOURCE_REPOSITORY = {
	id: SOURCE_ID,
	name: "Shop",
	owner: { login: "ACME" },
	default_branch: "main",
	private: true,
	archived: false,
	visibility: "private",
};
const SOURCE_REF = { ref: "refs/heads/main", object: { sha: COMMIT, type: "commit" } };
const SOURCE_FILE = {
	path: "security/credential-impact.json",
	type: "blob",
	mode: "100644",
	sha: SHA,
	size: EMPTY_JSON.length,
};

function sourceFetch({
	repository = SOURCE_REPOSITORY,
	ref = SOURCE_REF,
	tree = { truncated: false, tree: [SOURCE_FILE] },
	blob = () => new Response(EMPTY_JSON),
}: {
	repository?: unknown;
	ref?: unknown;
	tree?: unknown;
	blob?: () => Response;
} = {}) {
	return fakeFetch((request) => {
		const url = new URL(request.url);
		switch (`${url.pathname}${url.search}`) {
			case SOURCE:
				return json(repository);
			case `${SOURCE}/git/ref/heads/main`:
				return json(ref);
			case `${SOURCE}/git/trees/${COMMIT}?recursive=1`:
				return json(tree);
			case `${SOURCE}/git/blobs/${SHA}`:
				return blob();
			default:
				throw new Error("Unplanned request");
		}
	});
}

describe("readCredentialImpactSource", () => {
	it("selects only the pinned v2 file when requested and never falls back to v1", async () => {
		const projection = { version: 2, incidents: [] };
		const v2 = { ...SOURCE_FILE, path: "security/credential-impact-v2.json" };
		const { fetch, requests } = sourceFetch({
			tree: { truncated: false, tree: [SOURCE_FILE, v2] },
			blob: () => new Response(JSON.stringify(projection)),
		});
		await expect(readCredentialImpactSourceV2(REPO, SOURCE_ID, TOKEN, { fetch })).resolves.toEqual({
			commit: COMMIT,
			projection,
		});
		expect(requests).toHaveLength(4);
		const missing = sourceFetch();
		await expect(
			readCredentialImpactSourceV2(REPO, SOURCE_ID, TOKEN, missing),
		).rejects.toMatchObject({ failure: "not_found" });
		expect(missing.requests).toHaveLength(3);
	});

	it("reads only the designated file by immutable id, commit and blob, disallowing redirects", async () => {
		const { fetch, requests } = sourceFetch();
		await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, { fetch })).resolves.toEqual({
			commit: COMMIT,
			projection: EMPTY_PROJECTION,
		});
		expect(requests.map(({ url }) => url)).toEqual([
			`https://api.github.com${SOURCE}`,
			`https://api.github.com${SOURCE}/git/ref/heads/main`,
			`https://api.github.com${SOURCE}/git/trees/${COMMIT}?recursive=1`,
			`https://api.github.com${SOURCE}/git/blobs/${SHA}`,
		]);
		expect(requests.every(({ redirect }) => redirect === "manual")).toBe(true);
		expect(
			requests.every(({ headers }) => headers.get("authorization") === `Bearer ${TOKEN}`),
		).toBe(true);
		expect(requests[3]?.headers.get("accept")).toBe("application/vnd.github.raw+json");
	});

	it("refuses a redirect without contacting its destination", async () => {
		const { fetch, requests } = sourceFetch({
			blob: () =>
				new Response(null, { status: 302, headers: { Location: "https://elsewhere.test/" } }),
		});
		await expect(
			readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, { fetch }),
		).rejects.toMatchObject({ status: 302 });
		expect(requests).toHaveLength(4);
		expect(
			requests.every(
				({ url, redirect }) => url.startsWith("https://api.github.com/") && redirect === "manual",
			),
		).toBe(true);
	});

	it("rejects invalid configured ids without a request and unrelated metadata before content", async () => {
		for (const id of [0, -1, 0.1, Number.MAX_SAFE_INTEGER + 1]) {
			const { fetch, requests } = sourceFetch();
			await expect(readCredentialImpactSource(REPO, id, TOKEN, { fetch })).rejects.toMatchObject({
				failure: "forbidden",
			});
			expect(requests).toHaveLength(0);
		}
		for (const overrides of [
			{ id: SOURCE_ID + 1 },
			{ owner: { login: "other-owner" } },
			{ name: "other-name" },
			{ name: "ShoK" },
			{ private: false },
			{ visibility: "internal" },
			{ archived: true },
			{ archived: undefined },
			{ default_branch: "develop" },
		]) {
			const { fetch, requests } = sourceFetch({
				repository: { ...SOURCE_REPOSITORY, ...overrides },
			});
			await expect(
				readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, { fetch }),
			).rejects.toBeInstanceOf(UpstreamError);
			expect(requests.map((request) => new URL(request.url).pathname)).toEqual([SOURCE]);
		}
	});

	it("requires an unambiguous regular file and a complete immutable tree before fetching a blob", async () => {
		const wrongRef = sourceFetch({ ref: { ...SOURCE_REF, object: { sha: COMMIT, type: "tag" } } });
		await expect(
			readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, wrongRef),
		).rejects.toBeInstanceOf(UpstreamError);
		expect(wrongRef.requests).toHaveLength(2);
		for (const tree of [
			{ truncated: true, tree: [SOURCE_FILE] },
			{ truncated: false, tree: [SOURCE_FILE, SOURCE_FILE] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, mode: "120000" }] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, mode: "160000", type: "commit" }] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, mode: undefined }] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, sha: "main" }] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, size: undefined }] },
			{ truncated: false, tree: [{ ...SOURCE_FILE, size: MAX_SOURCE_BYTES + 1 }] },
		]) {
			const mock = sourceFetch({ tree });
			await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, mock)).rejects.toMatchObject({
				failure: "invalid_response",
			});
			expect(mock.requests).toHaveLength(3);
		}
		const missing = sourceFetch({
			tree: { truncated: false, tree: [{ ...SOURCE_FILE, path: "other.json" }] },
		});
		await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, missing)).rejects.toMatchObject(
			{
				failure: "not_found",
			},
		);
		expect(missing.requests).toHaveLength(3);
	});

	it("accepts exactly 64 KiB with no Content-Length, and rejects excess actual bytes with any header", async () => {
		const tree = { truncated: false, tree: [{ ...SOURCE_FILE, size: MAX_SOURCE_BYTES }] };
		const paddedJson = EMPTY_JSON.padEnd(MAX_SOURCE_BYTES);
		const exact = sourceFetch({ tree, blob: () => new Response(paddedJson) });
		await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, exact)).resolves.toMatchObject({
			projection: EMPTY_PROJECTION,
		});

		for (const length of [undefined, "5", "unknown"]) {
			const headers = length === undefined ? undefined : { "Content-Length": length };
			let cancelled = false;
			const mock = sourceFetch({
				tree,
				blob: () =>
					new Response(
						new ReadableStream({
							start(controller) {
								controller.enqueue(new TextEncoder().encode(paddedJson));
								controller.enqueue(Uint8Array.of(32));
							},
							cancel() {
								cancelled = true;
							},
						}),
						{ headers },
					),
			});
			await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, mock)).rejects.toMatchObject({
				failure: "invalid_response",
			});
			expect(cancelled).toBe(true);
		}
	});

	it("rejects an oversized Content-Length before reading and a body shorter than the Git tree size", async () => {
		let pulled = false;
		const oversized = sourceFetch({
			blob: () =>
				new Response(
					new ReadableStream(
						{
							pull() {
								pulled = true;
							},
						},
						{ highWaterMark: 0 },
					),
					{ headers: { "Content-Length": String(MAX_SOURCE_BYTES + 1) } },
				),
		});
		await expect(
			readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, oversized),
		).rejects.toMatchObject({
			failure: "invalid_response",
		});
		expect(pulled).toBe(false);
		const short = sourceFetch({ blob: () => new Response("{}") });
		await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, short)).rejects.toMatchObject({
			failure: "invalid_response",
		});
	});

	it("sanitizes all errors and distinguishes invalid files from explicit empty projections", async () => {
		const sensitive = "raw fixture text";
		const invalidContent = [
			new TextEncoder().encode(sensitive),
			new TextEncoder().encode(JSON.stringify({ ...EMPTY_PROJECTION, [sensitive]: sensitive })),
			Uint8Array.of(255),
		];
		const invalidMocks = invalidContent.map((bytes) =>
			sourceFetch({
				tree: { truncated: false, tree: [{ ...SOURCE_FILE, size: bytes.byteLength }] },
				blob: () => new Response(bytes),
			}),
		);
		for (const [mock, failure] of [
			...invalidMocks.map((mock) => [mock, "invalid_response"] as const),
			[sourceFetch({ blob: () => new Response(sensitive, { status: 404 }) }), "not_found"],
			[
				sourceFetch({
					blob: () =>
						new Response(null, {
							status: 302,
							headers: { Location: `https://example.test/${sensitive}` },
						}),
				}),
				"invalid_response",
			],
			[
				fakeFetch(() => {
					throw new Error(sensitive);
				}),
				"unavailable",
			],
		] as const) {
			await expect(readCredentialImpactSource(REPO, SOURCE_ID, TOKEN, mock)).rejects.toMatchObject({
				name: "UpstreamError",
				service: "github",
				failure,
				message: "GitHub credential impact source could not be read",
				cause: undefined,
			});
		}
	});
});
