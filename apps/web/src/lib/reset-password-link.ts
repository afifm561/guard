/** The token a reset link carries: the fragment first, with the query only for legacy links. */
export function selectResetToken(
	fragmentToken: string | null | undefined,
	queryToken: string | undefined,
): string | null | undefined {
	return fragmentToken ?? queryToken;
}

/** A newly opened reset link has no outcome yet, even when it replaces one in the same tab. */
export function resetOutcomeForLink() {
	return { expired: false, error: null, done: false } as const;
}
