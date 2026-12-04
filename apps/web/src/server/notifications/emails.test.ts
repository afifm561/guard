import { parseCredentialImpactProjection } from "@gateweave/guard-scan";
import { describe, expect, it } from "vitest";
import { alertEmail, digestEmail, severityCounts, subjectForEmail } from "./emails";

const finding = (severity: string, title: string, subject: string, connection = "Main") => ({
	severity,
	title,
	subject,
	connection,
});

describe("subjectForEmail", () => {
	it("keeps a lockfile's path out", () => {
		expect(subjectForEmail("lodash@4.17.20 in apps/web/package-lock.json")).toBe("lodash@4.17.20");
	});

	it("leaves a zone or an account as it is", () => {
		expect(subjectForEmail("example.com")).toBe("example.com");
		expect(subjectForEmail("023e105f4ecef8ad9ca31a8372d0c353")).toBe(
			"023e105f4ecef8ad9ca31a8372d0c353",
		);
	});
});

describe("severityCounts", () => {
	it("counts most severe first", () => {
		const found = [{ severity: "high" }, { severity: "critical" }, { severity: "high" }];
		expect(severityCounts(found)).toBe("1 critical, 2 high");
	});
});

describe("alertEmail", () => {
	const links = {
		open: "https://guard.example/ws/findings",
		unsubscribe: "https://guard.example/api/unsubscribe/x",
	};

	it("names each finding by title and where it is, and links to Findings", () => {
		const email = alertEmail({
			workspace: "Acme",
			findings: [
				finding("critical", "DMARC is missing or misconfigured", "example.com"),
				finding("high", "A vulnerable package", "lodash@4.17.20 in package-lock.json", "api"),
			],
			links,
		});
		expect(email.subject).toBe("Acme: 2 new serious findings (1 critical, 1 high)");
		expect(email.text).toContain("DMARC is missing or misconfigured (example.com, Main)");
		expect(email.text).toContain("A vulnerable package (lodash@4.17.20, api)");
		expect(email.text).not.toContain("package-lock.json");
		expect(email.text).toContain("Open Findings: https://guard.example/ws/findings");
		expect(email.html).toContain('href="https://guard.example/api/unsubscribe/x"');
	});

	it("escapes what people typed", () => {
		const email = alertEmail({
			workspace: "<b>Acme</b>",
			findings: [finding("critical", "<script>alert(1)</script>", "a&b.com", "Main")],
			links,
		});
		expect(email.html).not.toContain("<script>");
		expect(email.html).not.toContain("<b>Acme</b>");
		expect(email.html).toContain("a&amp;b.com");
	});

	it("lists a few in full and counts the rest", () => {
		const findings = Array.from({ length: 20 }, (_, n) =>
			finding("critical", `Problem ${n}`, `zone${n}.com`),
		);
		const email = alertEmail({ workspace: "Acme", findings, links });
		expect(email.text).toContain("Problem 14");
		expect(email.text).not.toContain("Problem 15");
		expect(email.text).toContain("And 5 more");
	});

	it("works without an address to link to", () => {
		const email = alertEmail({
			workspace: "Acme",
			findings: [finding("critical", "A problem", "example.com")],
			links: {},
		});
		expect(email.text).not.toContain("http");
	});
});

describe("credential impact alerts", () => {
	const privateComponent = "omit-this-unmapped-component-abcdefghijk";
	const privateTitle = "do not serialize the raw title";
	const privateSubject = "do not serialize the raw subject";
	const links = {
		open: "https://guard.example/ws/findings",
		unsubscribe: "https://guard.example/api/unsubscribe/x",
	};

	function credentialFinding(
		impact: unknown = [
			{ component: "mailbox-cli", dependency: "confirmed", health: "unknown" },
			{ component: "deploy-job", dependency: "different-credential", health: "unknown" },
			{ component: "storefront", dependency: "unknown", health: "reachable" },
			{ component: privateComponent, dependency: "unknown", health: "unknown" },
		],
	) {
		const projection = parseCredentialImpactProjection({
			version: 1,
			incidents: [
				{
					issue: "SEC-58",
					revision: 1,
					observedAt: "2026-12-04T13:29:00Z",
					severity: "critical",
					state: "active-exposure",
					nextAction: "verify-consumers",
					impact,
				},
			],
		});
		const [incident] = projection.incidents;
		if (!incident) throw new Error("Missing credential impact fixture");
		return {
			...finding("critical", privateTitle, privateSubject),
			credentialImpact: {
				incident,
				componentLabels: new Map([
					["mailbox-cli", "Mail & Reports CLI"],
					["deploy-job", "Site deployment"],
					["storefront", "Storefront"],
				]),
			},
		};
	}

	it("makes evidence, observed service health, and the next step readable", () => {
		const email = alertEmail({ workspace: "Acme", findings: [credentialFinding()], links });
		expect(email.subject).toBe("Acme: An exposed credential is still active");
		expect(email.text).toContain("Evidence checked 2026-12-04 13:29:00 UTC.");
		expect(email.text).toContain("Confirmed to use this credential: Mail & Reports CLI.");
		expect(email.text).toContain(
			"Different credential verified for checked activity: Site deployment.",
		);
		expect(email.text).toContain("Usage still being checked: Storefront, Unnamed service 1.");
		expect(email.text).toContain("Storefront was reachable.");
		expect(email.text).not.toContain("github.com");
		expect(email.text).toContain("Identify every service that still uses the credential.");
		expect(email.html).toContain("Mail &amp; Reports CLI");
		const track = "https://track.gateweave.com/gateweave/issue/SEC-58";
		expect(email.text.split(track)).toHaveLength(2);
		expect(email.html.split(`href="${track}"`)).toHaveLength(2);
		expect(email.html).toContain('href="https://guard.example/api/unsubscribe/x"');
		for (const part of [email.subject, email.text, email.html]) {
			for (const forbidden of [privateComponent, privateTitle, privateSubject]) {
				expect(part).not.toContain(forbidden);
			}
		}
	});

	it("pairs each Actions link with its own service and audited UTC window", () => {
		const withEvidence = credentialFinding([
			{
				component: "deploy-job",
				dependency: "different-credential",
				health: "unknown",
				verifiedRuns: [
					{
						repository: "Example/site",
						runId: "12345678901234567890",
						from: "2026-12-03T23:59:00Z",
						to: "2026-12-04T00:01:00.123Z",
					},
					{
						repository: "Example/site",
						runId: "3",
						from: "2026-12-04T10:00:00Z",
						to: "2026-12-04T11:00:00Z",
					},
				],
			},
			{
				component: "mailbox-cli",
				dependency: "different-credential",
				health: "unknown",
				verifiedRuns: [
					{
						repository: "Example/tools",
						runId: "2",
						from: "2026-12-04T13:28:00Z",
						to: "2026-12-04T13:29:00Z",
					},
				],
			},
			{ component: "storefront", dependency: "different-credential", health: "unknown" },
		]);
		const email = alertEmail({ workspace: "Acme", findings: [withEvidence], links });
		const evidence = [
			[
				"Site deployment",
				"Site deployment",
				"2026-12-03 23:59:00 UTC to 2026-12-04 00:01:00.123 UTC",
				"site/actions/runs/12345678901234567890",
			],
			[
				"Site deployment",
				"Site deployment",
				"2026-12-04 10:00:00 UTC to 2026-12-04 11:00:00 UTC",
				"site/actions/runs/3",
			],
			[
				"Mail & Reports CLI",
				"Mail &amp; Reports CLI",
				"2026-12-04 13:28:00 UTC to 2026-12-04 13:29:00 UTC",
				"tools/actions/runs/2",
			],
		];
		for (const [name, escapedName, window, path] of evidence) {
			const url = `https://github.com/Example/${path}`;
			expect(email.text).toContain(
				`Provider activity for ${name} from ${window}. GitHub Actions run: ${url}\n`,
			);
			expect(email.html).toContain(
				`Provider activity for ${escapedName} from ${window}. <a href="${url}">GitHub Actions run</a></li>`,
			);
		}
		expect(email.html.match(/href="https:\/\/github\.com\//g)).toHaveLength(3);
		for (const part of [email.text, email.html]) {
			expect(part).not.toContain("Provider activity for Storefront");
			expect(part).not.toMatch(/was reachable|verified outage/);
		}
	});

	it("keeps unnamed and colliding labels distinct when the feed reorders rows", () => {
		const impact = [
			{ component: "private-z", dependency: "unknown", health: "outage" },
			{ component: "private-a", dependency: "unknown", health: "reachable" },
			{ component: "storefront", dependency: "unknown", health: "unknown" },
			{ component: "mailbox-cli", dependency: "unknown", health: "reachable" },
			{ component: "deploy-job", dependency: "unknown", health: "outage" },
		];
		for (const rows of [impact, [...impact].reverse()]) {
			const report = credentialFinding(rows);
			report.credentialImpact.componentLabels.set("storefront", "Unnamed service 1");
			report.credentialImpact.componentLabels.set("mailbox-cli", "Shared   service");
			report.credentialImpact.componentLabels.set("deploy-job", "Shared service");
			const email = alertEmail({ workspace: "Acme", findings: [report], links });
			for (const part of [email.text, email.html]) {
				expect(part).toContain(
					`Usage still being checked: ${
						rows === impact
							? "Unnamed service 3, Unnamed service 2, Unnamed service 1, Shared service (2), Shared service"
							: "Shared service, Shared service (2), Unnamed service 1, Unnamed service 2, Unnamed service 3"
					}.`,
				);
				expect(part).toContain("Unnamed service 2 was reachable.");
				expect(part).toContain("Unnamed service 3 had a verified outage.");
				expect(part).toContain("Shared service (2) was reachable.");
				expect(part).toContain("Shared service had a verified outage.");
				for (const { component } of rows) expect(part).not.toContain(component);
			}
		}
	});

	it("keeps the normal findings action and details when an alert contains both types", () => {
		const email = alertEmail({
			workspace: "Acme",
			findings: [finding("high", "A routine finding", "example.com"), credentialFinding()],
			links,
		});
		expect(email.subject).toBe("Acme: 2 new serious findings (1 critical, 1 high)");
		expect(email.text).toContain("A routine finding (example.com, Main)");
		expect(email.text).toContain("Credential impact (SEC-58)");
		expect(email.text).toContain("Open Findings: https://guard.example/ws/findings");
		expect(email.text).not.toContain(privateTitle);
	});
});

describe("digestEmail", () => {
	it("says what is open, new and resolved, and the week's traffic when it was read", () => {
		const email = digestEmail({
			workspace: "Acme",
			numbers: {
				open: { critical: 1, moderate: 4 },
				raised: 3,
				resolved: 2,
				traffic: { stopped: 12_345, challenged: 6 },
			},
			newest: [finding("critical", "DMARC is missing or misconfigured", "example.com")],
			links: {},
		});
		expect(email.text).toContain("5 findings are open in Acme.");
		expect(email.text).toContain("- Critical: 1");
		expect(email.text).toContain("- Moderate: 4");
		expect(email.text).toContain("- New: 3");
		expect(email.text).toContain("- Resolved: 2");
		expect(email.text).toContain("12,345");
	});

	it("leaves traffic out when none was read", () => {
		const email = digestEmail({
			workspace: "Acme",
			numbers: { open: {}, raised: 0, resolved: 0, traffic: null },
			newest: [],
			links: {},
		});
		expect(email.text).toContain("Nothing is open in Acme.");
		expect(email.text).not.toContain("Traffic");
	});
});
