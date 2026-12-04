import { describe, expect, it } from "vitest";
import {
	type CredentialImpactIncident,
	parseCredentialImpactProjection,
	parseCredentialImpactSourceProjection,
} from "../src";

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

const run = {
	repository: "Example/build.deploy",
	runId: "12345678901234567890",
	from: "2024-02-29T11:09:25.000Z",
	to: incident.observedAt,
};

function withRuns(verifiedRuns: unknown, dependency = "different-credential") {
	return projection({
		...incident,
		impact: [{ ...incident.impact[0], dependency, verifiedRuns }],
	});
}

describe("credential impact projection", () => {
	it("accepts closed v2 source metadata and rejects duplicate or unsafe identity", () => {
		const { issue, ...facts } = incident;
		const v2 = {
			...facts,
			incidentId: `inc-${"1".repeat(32)}`,
			observationId: `obs-${"2".repeat(32)}`,
			materialRevision: 1,
		};
		const source = (...incidents: unknown[]) => ({ version: 2, incidents });
		expect(parseCredentialImpactSourceProjection(source(v2))).toEqual(source(v2));
		for (const invalid of [
			source({ ...v2, issue }),
			source({ ...v2, materialRevision: 2 }),
			source({ ...v2, revision: 1001 }),
			source(v2, { ...v2, incidentId: `inc-${"3".repeat(32)}` }),
			source(v2, { ...v2, observationId: `obs-${"3".repeat(32)}` }),
			source({ ...v2, impact: [{ ...incident.impact[0], component: issue.toLowerCase() }] }),
			source({ ...v2, impact: [{ ...incident.impact[0], dependency: "different-credential" }] }),
			source({
				...v2,
				impact: [
					{
						...incident.impact[0],
						dependency: "different-credential",
						verifiedRuns: [{ ...run, repository: `Example/${issue.toLowerCase()}` }],
					},
				],
			}),
		]) {
			expect(() => parseCredentialImpactSourceProjection(invalid)).toThrow(
				"Invalid credential impact projection",
			);
		}
	});

	it("keeps v1 incidents valid with or without verified runs", () => {
		const legacy = projection(incident);
		const verified = withRuns([
			run,
			{ ...run, runId: "1" },
			{ ...run, repository: "Example/other-build" },
		]);
		expect(parseCredentialImpactProjection(legacy)).toEqual(legacy);
		expect(parseCredentialImpactProjection(verified)).toEqual(verified);
	});

	it("accepts only bounded, distinct run references on different-credential rows", () => {
		for (const runs of [
			null,
			undefined,
			[],
			[run, ...["1", "2", "3"].map((runId) => ({ ...run, runId }))],
			[run, { ...run, repository: "example/BUILD.deploy" }],
			[{ ...run, url: "https://example.test/run" }],
		]) {
			reject(withRuns(runs));
		}
		for (const dependency of ["confirmed", "unknown"]) reject(withRuns([run], dependency));
	});

	it("rejects unsafe or noncanonical repository and run identifiers", () => {
		for (const repository of [
			"https://github.com/Example/build",
			"//Example/build",
			"Example/../build",
			"Example/..",
			"Example/build#fragment",
			"Example/build?tab=actions",
			"Example/build%2Fother",
			"Example/build\\other",
			"Example/build/",
			" Example/build",
			"Example/build\n",
		]) {
			reject(withRuns([{ ...run, repository }]));
		}
		for (const runId of [1, "0", "01", "-1", "1e3", "1/2", "1?x", "1\n", "1".repeat(21)]) {
			reject(withRuns([{ ...run, runId }]));
		}
	});

	it("rejects non-UTC, inverted, or future provider intervals", () => {
		for (const window of [
			{ from: "2024-02-29T11:09:25.001Z" },
			{ to: "2024-02-29T11:09:25.001Z" },
			{ from: "2024-02-29T11:09:25+00:00" },
			{ to: "2024-02-30T11:09:25Z" },
		]) {
			reject(withRuns([{ ...run, ...window }]));
		}
	});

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
