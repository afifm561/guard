import { describe, expect, it } from "vitest";
import { resetOutcomeForLink, selectResetToken } from "#/lib/reset-password-link";

describe("selectResetToken", () => {
	it("uses the current fragment before a legacy query token", () => {
		expect(selectResetToken("fresh-fragment", "stale-query")).toBe("fresh-fragment");
	});

	it("keeps an already-sent query link working when there is no fragment", () => {
		expect(selectResetToken(null, "legacy-query")).toBe("legacy-query");
	});
});

describe("resetOutcomeForLink", () => {
	it("clears the previous link's outcome", () => {
		expect(resetOutcomeForLink()).toEqual({ expired: false, error: null, done: false });
	});
});
