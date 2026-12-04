import { describe, expect, it } from "vitest";
import { type CredentialImpactIncident, parseCredentialImpactProjection } from "../src";

const incident: CredentialImpactIncident = {
	issue: "SEC-7",
	revision: 1,
	observedAt: "2024-02-29T11:09:25Z",
	severity: "high",
	state: "active-exposure",
	nextAction: "verify-consumers",
	impact: [{ component: "mail-inbox", dependency: "confirmed", health: "reachable" }],
};

function projection(...incidents: unknown[]) {
	return { version: 1, incidents };
}

function reject(value: unknown) {
	expect(() => parseCredentialImpactProjection(value)).toThrow(
		new Error("Invalid credential impact projection"),
	);
}

describe("credential impact projection", () => {
	it("accepts empty input and the boundary counts without changing the validated data", () => {
		expect(parseCredentialImpactProjection(projection())).toEqual(projection());
		const twenty = Array.from({ length: 20 }, (_, index) => ({
			...incident,
			issue: `SEC-${999999 - index}`,
			revision: Number.MAX_SAFE_INTEGER,
			impact: Array.from({ length: 12 }, (_, slot) => ({
				component: `${"a".repeat(62)}${String(slot).padStart(2, "0")}`,
				dependency: "different-credential",
				health: "unknown",
			})),
		}));
		const input = projection(...twenty);
		expect(parseCredentialImpactProjection(input)).toEqual(input);
	});

	it("requires the exact shape and rejects unrecognized enum values", () => {
		const [impact] = incident.impact;
		for (const value of [
			null,
			[],
			{ version: 1 },
			{ version: 1, incidents: {} },
			{ ...projection(), version: "1" },
			{ ...projection(), extra: true },
			projection({ ...incident, extra: true }),
			projection({ ...incident, severity: "low" }),
			projection({ ...incident, state: "dismissed" }),
			projection({ ...incident, nextAction: "rotate-now" }),
			projection({ ...incident, impact: [{ ...impact, extra: true }] }),
			projection({ ...incident, impact: [{ ...impact, dependency: "suspected" }] }),
			projection({ ...incident, impact: [{ ...impact, health: "degraded" }] }),
		]) {
			reject(value);
		}
	});

	it("bounds and validates issue, revision and component identities", () => {
		for (const issue of ["SEC-0", "SEC-01", "SEC-1000000", "GRD-1", "SEC-7\n"]) {
			reject(projection({ ...incident, issue }));
		}
		for (const revision of [0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1, "1"]) {
			reject(projection({ ...incident, revision }));
		}
		for (const component of ["", "Mail", "mail--inbox", "mail_inbox", "mail\n", "a".repeat(65)]) {
			reject(projection({ ...incident, impact: [{ ...incident.impact[0], component }] }));
		}
	});

	it("rejects duplicate issues and duplicate components within an incident", () => {
		reject(projection(incident, { ...incident, revision: 2 }));
		reject(projection({ ...incident, impact: [...incident.impact, ...incident.impact] }));
		expect(
			parseCredentialImpactProjection(projection(incident, { ...incident, issue: "SEC-8" })),
		).toEqual(projection(incident, { ...incident, issue: "SEC-8" }));
	});

	it("rejects oversize arrays before visiting an entry", () => {
		let visited = false;
		function oversize(length: number): unknown[] {
			const array: unknown[] = [];
			Object.defineProperty(array, 0, {
				get() {
					visited = true;
					return incident;
				},
			});
			array.length = length;
			return array;
		}
		reject({ version: 1, incidents: oversize(21) });
		reject(projection({ ...incident, impact: oversize(13) }));
		reject(projection({ ...incident, impact: [] }));
		expect(visited).toBe(false);
	});

	it("accepts UTC seconds and milliseconds and rejects normalized or non-UTC dates", () => {
		for (const observedAt of ["2024-02-29T11:09:25Z", "2024-02-29T11:09:25.123Z"]) {
			const input = projection({ ...incident, observedAt });
			expect(parseCredentialImpactProjection(input)).toEqual(input);
		}
		for (const observedAt of [
			"2023-02-29T11:09:25Z",
			"2024-04-31T11:09:25Z",
			"2024-02-29T24:00:00Z",
			"2024-02-29T11:09:25+00:00",
			"2024-02-29T11:09:25.1Z",
			"2024-02-29t11:09:25z",
		]) {
			reject(projection({ ...incident, observedAt }));
		}
	});

	it("does not preserve input, schema paths or causes in failure errors", () => {
		const sensitive = "raw fixture data";
		const throwingRecord = {
			get version() {
				throw new Error(sensitive);
			},
			incidents: [],
		};
		for (const value of [projection({ ...incident, [sensitive]: sensitive }), throwingRecord]) {
			try {
				parseCredentialImpactProjection(value);
				throw new Error("expected invalid projection to fail");
			} catch (error) {
				expect(error).toBeInstanceOf(Error);
				expect(error).toHaveProperty("message", "Invalid credential impact projection");
				expect(error).not.toHaveProperty("cause");
				expect(error).not.toHaveProperty("issues");
			}
		}
	});
});
