import { describe, expect, it } from "vitest";
import { parseOpsIncident } from "../src/ops-incidents";

const PATH = ".gateweave/ops-incidents/SYNTHETIC-1.json";
const forbiddenAssignment = ["token", "x"].join("=");

export const incident = {
	format: "gateweave-ops-incident/v1",
	incident: "SYNTHETIC-1",
	version: "2026-12-04T13:00:00Z+evidence-1",
	severity: "critical",
	state: "confirmed",
	happened:
		"A Cloudflare credential exposed in Git history is still active. The mailbox-management tool contains that credential.",
	affectedServices: ["Ever Smile mailbox management", "The storefront was reachable when checked"],
	differentCredentials: ["Recent site runs", "Recent deployment runs"],
	unresolvedExposure: "Other consumers are still being checked.",
	nextAction: "Rotate the exposed credential and finish the consumer review.",
	observedAt: "2026-12-04T13:00:00Z",
	evidence: [
		{
			label: "Credential review",
			url: "https://github.com/gateweavehq/ops/security/evidence/synthetic-1",
		},
	],
	trackIssue: "https://track.gateweave.com/gateweave/issue/SYNTHETIC-1",
};

describe("an Ops incident projection", () => {
	it("admits the defined SYNTHETIC-1-shaped fields and canonicalizes them", () => {
		const parsed = parseOpsIncident(PATH, JSON.stringify(incident));
		if (!("incident" in parsed)) throw new Error(parsed.error);
		expect(parsed.incident.incident).toBe("SYNTHETIC-1");
		const again = parseOpsIncident(PATH, JSON.stringify(incident));
		if (!("incident" in again)) throw new Error(again.error);
		expect(parsed.material).toBe(again.material);
		expect(parsed.material).not.toContain("token");
	});

	it("admits only the incident its file names", () => {
		const wrong = { ...incident, incident: "SEC-59" };
		expect(parseOpsIncident(PATH, JSON.stringify(wrong))).toEqual({
			error: "not the incident projection shape",
		});
	});

	it("refuses free-form fields, secret-looking values, addresses and unallowlisted links", () => {
		const cases = [
			{ ...incident, raw: "provider log" },
			{ ...incident, happened: forbiddenAssignment },
			{ ...incident, happened: "write to owner@example.com" },
			{ ...incident, happened: "the address is 192.0.2.10" },
			{ ...incident, happened: "the address is 2001:db8:85a3::8a2e:370:7334" },
			{ ...incident, happened: "the loopback address is ::1" },
			{ ...incident, evidence: [{ label: "elsewhere", url: "https://evil.example/x" }] },
			{ ...incident, trackIssue: "https://track.example/gateweave/issue/SYNTHETIC-1" },
		];
		for (const value of cases) {
			expect(parseOpsIncident(PATH, JSON.stringify(value))).toEqual({
				error: "not the incident projection shape",
			});
		}
	});
});
