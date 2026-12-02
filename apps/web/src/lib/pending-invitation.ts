const LEGACY_STORAGE_KEY = "gateweave.guard.pendingInvitation";
const STORAGE_PREFIX = `${LEGACY_STORAGE_KEY}.`;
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

function keyFor(flow: string | undefined): string {
	return flow ? `${STORAGE_PREFIX}${flow}` : LEGACY_STORAGE_KEY;
}

/** A random, non-secret handle for one invitation's path through sign-in and verification. */
export function newInvitationFlow(): string {
	return globalThis.crypto.randomUUID();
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

function rememberIn(
	storage: InvitationStorage | undefined,
	id: string,
	flow: string | undefined,
	now: number,
): boolean {
	const value: StoredInvitation = { id, expiresAt: now + LIFETIME_MS };
	try {
		if (!storage) return false;
		storage.setItem(keyFor(flow), JSON.stringify(value));
		return true;
	} catch {
		return false;
	}
}

function clearIn(storage: InvitationStorage | undefined, flow?: string): void {
	try {
		storage?.removeItem(keyFor(flow));
	} catch {
		// A browser that refuses storage has nothing to clear.
	}
}

function readStored(
	storage: InvitationStorage | undefined,
	flow: string | undefined,
	now: number,
): string | undefined {
	let text: string | null = null;
	try {
		text = storage?.getItem(keyFor(flow)) ?? null;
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
		clearIn(storage, flow);
		return undefined;
	}
}

export type OpenedInvitation =
	| { kind: "malformed" }
	| { kind: "missing" }
	| { kind: "invitation"; invitationId: string; flow: string; handoffFailed: boolean };

/**
 * The page's browser-side open step, apart from the server preview: choose the fragment before the
 * handoff, keep it under its own flow when storage allows it, and remove it from the address exactly
 * once. Without a flow the legacy single-entry key is read, so a handoff made before flow handles
 * can finish.
 */
export function openInvitationLink(
	hash: string,
	flow: string | undefined,
	storage: InvitationStorage | undefined,
	clearAddress: (flow: string | undefined) => void,
	now = Date.now(),
): OpenedInvitation {
	const link = invitationForPage(hash, readStored(storage, flow, now));
	if (link.kind === "malformed") {
		clearIn(storage, flow);
		clearAddress(flow);
		return link;
	}
	if (link.kind === "missing") return link;
	let handoffFailed = false;
	let invitationFlow = flow;
	if (link.fromHash) {
		invitationFlow = newInvitationFlow();
		handoffFailed = !rememberIn(storage, link.fromHash, invitationFlow, now);
		clearAddress(invitationFlow);
	} else if (!flow) {
		invitationFlow = newInvitationFlow();
		handoffFailed = !rememberIn(storage, link.invitationId, invitationFlow, now);
		clearIn(storage);
		clearAddress(invitationFlow);
	}
	if (!invitationFlow) return { kind: "missing" };
	return {
		kind: "invitation",
		invitationId: link.invitationId,
		flow: invitationFlow,
		handoffFailed,
	};
}

/**
 * Keeps one browser handoff while sign-in, a provider or email verification leaves this page.
 * localStorage, not sessionStorage, because an email link often opens a new tab. Without a flow the
 * legacy single-entry key is read, so a handoff made before flow handles can finish.
 */
export function rememberPendingInvitation(id: string, flow?: string, now = Date.now()): boolean {
	return rememberIn(storage(), id, flow, now);
}

export function readPendingInvitation(flow?: string, now = Date.now()): string | undefined {
	return readStored(storage(), flow, now);
}

export function clearPendingInvitation(flow?: string): void {
	clearIn(storage(), flow);
}
