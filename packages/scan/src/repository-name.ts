export interface RepositoryName {
	readonly owner: string;
	readonly name: string;
}

export const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
export const NAME = /^[A-Za-z0-9._-]{1,100}$/;

/** "owner/name" or a github.com URL of a repository; null for anything else. */
export function parseRepositoryName(input: string): RepositoryName | null {
	let path = input.trim();
	const url = /^https:\/\/github\.com\/(.+?)\/?$/.exec(path);
	if (url?.[1]) path = url[1].replace(/\.git$/, "");
	const [owner, name, ...rest] = path.split("/");
	if (owner === undefined || name === undefined || rest.length > 0) return null;
	if (!OWNER.test(owner) || !NAME.test(name) || name === "." || name === "..") return null;
	return { owner, name };
}
