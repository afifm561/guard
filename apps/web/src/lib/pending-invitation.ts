const STORAGE_KEY = "gateweave.guard.pendingInvitation";
const LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;

interface StoredInvitation {
	id: string;
	expiresAt: number;
}

function storage(): Storage | undefined {
	try {
		return window.localStorage;
	} catch {
		return undefined;
	}
}

/** The invitation id in a fragment, decoded and bounded like the server-side validator. */
export function invitationIdFromHash(hash: string): string | undefined {
	if (!hash.startsWith("#")) return undefined;
	try {
		const id = decodeURIComponent(hash.slice(1));
		return id.length > 0 && id.length <= 128 && !id.includes("/") ? id : undefined;
	} catch {
		return undefined;
	}
}

export type InvitationLinkState =
	| { kind: "malformed" }
	| { kind: "missing" }
	| { kind: "invitation"; invitationId: string; fromHash?: string };

/** The invitation a fragment-only link asks the page to open, with legacy storage as fallback. */
export function invitationForPage(hash: string, stored: string | undefined): InvitationLinkState {
	const fromHash = invitationIdFromHash(hash);
	if (hash.length > 1 && !fromHash) return { kind: "malformed" };
	const invitationId = fromHash ?? stored;
	return invitationId ? { kind: "invitation", invitationId, fromHash } : { kind: "missing" };
}

type InvitationStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

function rememberIn(storage: InvitationStorage | undefined, id: string, now: number): boolean {
	const value: StoredInvitation = { id, expiresAt: now + LIFETIME_MS };
	try {
		storage?.setItem(STORAGE_KEY, JSON.stringify(value));
		return true;
	} catch {
		return false;
	}
}

function clearIn(storage: InvitationStorage | undefined): void {
	try {
		storage?.removeItem(STORAGE_KEY);
	} catch {
		// A browser that refuses storage has nothing to clear.
	}
}

function readStored(storage: InvitationStorage | undefined, now: number): string | undefined {
	let text: string | null = null;
	try {
		text = storage?.getItem(STORAGE_KEY) ?? null;
	} catch {
		return undefined;
	}
	if (!text) return undefined;
	try {
		const stored = JSON.parse(text) as StoredInvitation;
		if (typeof stored.id !== "string" || typeof stored.expiresAt !== "number") throw new Error();
		if (stored.expiresAt <= now) throw new Error();
		return stored.id;
	} catch {
		clearIn(storage);
		return undefined;
	}
}

export type OpenedInvitation =
	| { kind: "malformed" }
	| { kind: "missing" }
	| { kind: "invitation"; invitationId: string; handoffFailed: boolean };

/**
 * The page's browser-side open step, apart from the server preview: choose the fragment before the
 * handoff, keep the fragment when storage allows it, and remove it from the address exactly once.
 */
export function openInvitationLink(
	hash: string,
	storage: InvitationStorage | undefined,
	clearAddress: () => void,
	now = Date.now(),
): OpenedInvitation {
	const link = invitationForPage(hash, readStored(storage, now));
	if (link.kind === "malformed") {
		clearIn(storage);
		clearAddress();
		return link;
	}
	if (link.kind === "missing") return link;
	let handoffFailed = false;
	if (link.fromHash) {
		handoffFailed = !rememberIn(storage, link.fromHash, now);
		clearAddress();
	}
	return { kind: "invitation", invitationId: link.invitationId, handoffFailed };
}

/**
 * Keeps the browser's pending invitation while sign-in, a provider or email verification leaves
 * this page. localStorage, not sessionStorage, because an email link often opens a new tab.
 */
export function rememberPendingInvitation(id: string, now = Date.now()): boolean {
	return rememberIn(storage(), id, now);
}

export function readPendingInvitation(now = Date.now()): string | undefined {
	return readStored(storage(), now);
}

export function clearPendingInvitation(): void {
	clearIn(storage());
}
