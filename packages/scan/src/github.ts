import { z } from "zod";
import {
	parseCredentialImpactProjection,
	parseCredentialImpactSourceProjection,
} from "./credential-impact";
import { UpstreamError } from "./errors";
import { apiBase, type FetchOptions, readJson, retryAfterSeconds, send } from "./http";
import { type LockfileFormat, lockfileFormat } from "./lockfiles";
import { NAME, OWNER, type RepositoryName } from "./repository-name";

export { parseRepositoryName, type RepositoryName } from "./repository-name";

// GitHub, read with a fine-grained token limited to the repositories someone chose, with
// "Contents: Read" and nothing more. Guard reads the default branch's file list and its
// lockfiles, plus the designated report from a pinned private repository. It never writes.

const GITHUB_API = "https://api.github.com";
/** Lockfiles past this are skipped rather than read into a Worker's memory. */
export const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;
const CREDENTIAL_IMPACT_PATH = "security/credential-impact.json";
const CREDENTIAL_IMPACT_V2_PATH = "security/credential-impact-v2.json";
const MAX_CREDENTIAL_IMPACT_BYTES = 64 * 1024;

function headers(token: string, accept = "application/vnd.github+json"): HeadersInit {
	return {
		Accept: accept,
		Authorization: `Bearer ${token}`,
		"User-Agent": "Gateweave Guard",
		"X-GitHub-Api-Version": "2022-11-28",
	};
}

/** GitHub answers a spent rate limit with 403 or 429 and says when it resets. */
function rateLimit(response: Response): UpstreamError | null {
	if (response.status !== 403 && response.status !== 429) return null;
	const retry = retryAfterSeconds(response);
	const remaining = response.headers.get("x-ratelimit-remaining");
	if (retry === null && remaining !== "0") return null;
	const reset = Number(response.headers.get("x-ratelimit-reset"));
	const untilReset =
		Number.isFinite(reset) && reset > 0 ? Math.max(0, Math.ceil(reset - Date.now() / 1000)) : null;
	return new UpstreamError("github", "rate_limited", "github's rate limit is spent", {
		status: response.status,
		retryAfterSeconds: retry ?? untilReset,
	});
}

function get(
	url: string,
	token: string,
	options: FetchOptions,
	{ raw = false, rejectRedirects = false } = {},
): Promise<Response> {
	return send(
		"github",
		url,
		{
			headers: headers(token, raw ? "application/vnd.github.raw+json" : undefined),
			// Manual keeps credentials off redirect targets on the supported Workers date.
			...(rejectRedirects && { redirect: "manual" }),
		},
		options,
		rateLimit,
	);
}

function repoPath({ owner, name }: RepositoryName, options: FetchOptions): string {
	if (!OWNER.test(owner) || !NAME.test(name)) {
		throw new UpstreamError("github", "not_found", "That is not a GitHub repository name");
	}
	return `${apiBase(options, "github", GITHUB_API)}/repos/${owner}/${name}`;
}

export interface Repository extends RepositoryName {
	readonly id: number;
	readonly defaultBranch: string;
	readonly private: boolean;
	readonly archived: boolean;
}

const repositoryResponse = z.object({
	id: z.number().int(),
	name: z.string(),
	owner: z.object({ login: z.string() }),
	default_branch: z.string().min(1),
	private: z.boolean(),
	archived: z.boolean().catch(false),
});

export async function getRepository(
	repo: RepositoryName,
	token: string,
	options: FetchOptions = {},
): Promise<Repository> {
	const response = await get(repoPath(repo, options), token, options);
	const data = await readJson("github", response, repositoryResponse);
	return {
		id: data.id,
		owner: data.owner.login,
		name: data.name,
		defaultBranch: data.default_branch,
		private: data.private,
		archived: data.archived,
	};
}

const gitSha = z.string().regex(/^[0-9a-f]{40,64}$/);
const refResponse = z.object({ object: z.object({ sha: gitSha }) });

/** The commit a branch points at, so that a scan reads one consistent snapshot. */
export async function branchHead(
	repo: RepositoryName,
	branch: string,
	token: string,
	options: FetchOptions = {},
): Promise<string> {
	const ref = branch.split("/").map(encodeURIComponent).join("/");
	const response = await get(`${repoPath(repo, options)}/git/ref/heads/${ref}`, token, options);
	return (await readJson("github", response, refResponse)).object.sha;
}

export interface LockfileEntry {
	readonly path: string;
	readonly format: LockfileFormat;
	/** The blob's id, which changes only when the file does. */
	readonly sha: string;
	readonly size: number;
}

export interface LockfileList {
	readonly lockfiles: readonly LockfileEntry[];
	/** Lockfiles too large to read. */
	readonly tooLarge: readonly LockfileEntry[];
	/** GitHub listed only part of a very large repository; some lockfiles may be missing. */
	readonly truncated: boolean;
}

const treeEntry = z.object({
	path: z.string(),
	type: z.string(),
	sha: z.string(),
	size: z.number().int().nonnegative().optional(),
});
const treeResponse = z.object({ truncated: z.boolean().catch(false), tree: z.array(treeEntry) });

/** The lockfiles in a commit, outside any node_modules folder that was committed. */
export async function listLockfiles(
	repo: RepositoryName,
	commit: string,
	token: string,
	options: FetchOptions = {},
): Promise<LockfileList> {
	if (!/^[0-9a-f]{40,64}$/.test(commit)) {
		throw new UpstreamError("github", "not_found", "That is not a commit id");
	}
	const response = await get(
		`${repoPath(repo, options)}/git/trees/${commit}?recursive=1`,
		token,
		options,
	);
	const { tree, truncated } = await readJson("github", response, treeResponse);
	const lockfiles: LockfileEntry[] = [];
	const tooLarge: LockfileEntry[] = [];
	for (const item of tree) {
		if (item.type !== "blob" || item.path.split("/").includes("node_modules")) continue;
		const format = lockfileFormat(item.path);
		if (format === null) continue;
		const entry = { path: item.path, format, sha: item.sha, size: item.size ?? 0 };
		(entry.size > MAX_LOCKFILE_BYTES ? tooLarge : lockfiles).push(entry);
	}
	lockfiles.sort((a, b) => (a.path < b.path ? -1 : 1));
	return { lockfiles, tooLarge, truncated };
}

/** A file's text by its blob id. GitHub sends blobs of up to 100 MB raw. */
export async function readBlob(
	repo: RepositoryName,
	sha: string,
	token: string,
	options: FetchOptions = {},
): Promise<string> {
	if (!/^[0-9a-f]{40,64}$/.test(sha)) {
		throw new UpstreamError("github", "not_found", "That is not a blob id");
	}
	const response = await get(`${repoPath(repo, options)}/git/blobs/${sha}`, token, options, {
		raw: true,
	});
	const length = Number(response.headers.get("content-length"));
	if (Number.isFinite(length) && length > MAX_LOCKFILE_BYTES) {
		await response.body?.cancel();
		throw new UpstreamError("github", "invalid_response", "github sent a file larger than allowed");
	}
	return response.text();
}

const sourceRepositoryResponse = repositoryResponse.extend({
	name: z.string().regex(NAME),
	owner: z.object({ login: z.string().regex(OWNER) }),
	archived: z.boolean(),
	visibility: z.string().optional(),
});
const sourceGitSha = z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/);
const sourceRefResponse = z.object({
	ref: z.literal("refs/heads/main"),
	object: z.object({ sha: sourceGitSha, type: z.literal("commit") }),
});
const sourceTreeResponse = z.object({
	truncated: z.literal(false),
	tree: z.array(treeEntry.extend({ mode: z.string().optional() })),
});

async function readCredentialImpactBody(response: Response, size: number): Promise<unknown> {
	const stream = response.body;
	if (!stream || Number(response.headers.get("content-length")) > MAX_CREDENTIAL_IMPACT_BYTES) {
		void stream?.cancel().catch(() => undefined);
		throw new Error("Invalid credential impact file size");
	}

	const reader = stream.getReader();
	const bytes = new Uint8Array(size);
	let offset = 0;
	try {
		for (;;) {
			const { value, done } = await reader.read();
			if (done) break;
			if (value.byteLength > size - offset) throw new Error("Invalid credential impact file size");
			bytes.set(value, offset);
			offset += value.byteLength;
		}
	} finally {
		void reader.cancel().catch(() => undefined);
		reader.releaseLock();
	}
	if (offset !== size) throw new Error("Invalid credential impact file size");
	return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

/** Reads the designated report from one immutable commit of the configured private repository. */
export async function readCredentialImpactSource(
	repo: RepositoryName,
	expectedRepositoryId: number,
	token: string,
	options: FetchOptions = {},
) {
	return readImpactFile(repo, expectedRepositoryId, token, options, {
		path: CREDENTIAL_IMPACT_PATH,
		parse: parseCredentialImpactProjection,
	});
}

export async function readCredentialImpactSourceV2(
	repo: RepositoryName,
	expectedRepositoryId: number,
	token: string,
	options: FetchOptions = {},
) {
	return readImpactFile(repo, expectedRepositoryId, token, options, {
		path: CREDENTIAL_IMPACT_V2_PATH,
		parse: parseCredentialImpactSourceProjection,
	});
}

async function readImpactFile<Projection>(
	repo: RepositoryName,
	expectedRepositoryId: number,
	token: string,
	options: FetchOptions,
	fileSpec: { path: string; parse: (body: unknown) => Projection },
): Promise<{ commit: string; projection: Projection }> {
	try {
		if (
			!Number.isSafeInteger(expectedRepositoryId) ||
			expectedRepositoryId <= 0 ||
			!OWNER.test(repo.owner) ||
			!NAME.test(repo.name) ||
			repo.name === "." ||
			repo.name === ".."
		) {
			throw new UpstreamError("github", "forbidden", "Invalid credential impact repository");
		}
		const path = `${apiBase(options, "github", GITHUB_API)}/repositories/${expectedRepositoryId}`;
		const request = (suffix = "", raw = false) =>
			get(`${path}${suffix}`, token, options, { raw, rejectRedirects: true });
		const source = await readJson("github", await request(), sourceRepositoryResponse);
		if (
			source.id !== expectedRepositoryId ||
			source.owner.login.toLowerCase() !== repo.owner.toLowerCase() ||
			source.name.toLowerCase() !== repo.name.toLowerCase() ||
			!source.private ||
			source.archived ||
			source.default_branch !== "main" ||
			(source.visibility !== undefined && source.visibility !== "private")
		) {
			throw new UpstreamError("github", "forbidden", "Invalid credential impact repository");
		}
		const ref = await readJson("github", await request("/git/ref/heads/main"), sourceRefResponse);
		const commit = ref.object.sha;
		const { tree } = await readJson(
			"github",
			await request(`/git/trees/${commit}?recursive=1`),
			sourceTreeResponse,
		);
		const matches = tree.filter(({ path }) => path === fileSpec.path);
		const [file] = matches;
		if (!file) throw new UpstreamError("github", "not_found", "Missing credential impact file");
		if (
			matches.length !== 1 ||
			file.type !== "blob" ||
			(file.mode !== "100644" && file.mode !== "100755") ||
			!sourceGitSha.safeParse(file.sha).success ||
			file.size === undefined ||
			file.size > MAX_CREDENTIAL_IMPACT_BYTES
		) {
			throw new Error("Invalid credential impact tree entry");
		}
		const body = await readCredentialImpactBody(
			await request(`/git/blobs/${file.sha}`, true),
			file.size,
		);
		return { commit, projection: fileSpec.parse(body) };
	} catch (error) {
		// Network and JSON errors from the shared transport may carry untrusted causes.
		const upstream = error instanceof UpstreamError ? error : undefined;
		throw new UpstreamError(
			"github",
			upstream?.failure ?? (options.signal?.aborted ? "unavailable" : "invalid_response"),
			"GitHub credential impact source could not be read",
			{ status: upstream?.status, retryAfterSeconds: upstream?.retryAfterSeconds },
		);
	}
}
