import type { CredentialImpactIncident } from "@gateweave/guard-scan";
import { clip, compose, type Message, type Section } from "../email/templates";
import { ALERT_LISTED, type DigestNumbers } from "./rules";

/**
 * What an alert or digest may say about a finding: its title and where it is, as a person named
 * them (a zone, a repository, a package), and never anything a scan read. A dependency's subject
 * is `package@versions in path/to/lockfile`, and the path stays out.
 */
export interface Told {
	severity: string;
	title: string;
	subject: string;
	connection: string;
	credentialImpact?: CredentialImpactNotice;
}

export interface CredentialImpactNotice {
	incident: CredentialImpactIncident;
	/** Guard-owned display names. Reported component IDs are never shown as names. */
	componentLabels: ReadonlyMap<string, string>;
}

const IMPACT_HEADLINE: Record<CredentialImpactIncident["state"], string> = {
	"active-exposure": "An exposed credential is still active",
	contained: "A credential exposure has been contained",
	resolved: "A credential incident has been resolved",
};

const IMPACT_ACTION: Record<CredentialImpactIncident["nextAction"], string> = {
	"verify-consumers": "Identify every service that still uses the credential.",
	"verify-replacement": "Verify that confirmed consumers work with their replacement.",
	"revoke-old-credential": "Revoke the old credential after the verified cutover.",
	"review-activity": "Review the provider activity for unexpected use.",
	close: "Review the remediation evidence and close the incident.",
};

function impactTrackLink(issue: string): string {
	return `https://track.gateweave.com/gateweave/issue/${issue}`;
}

function impactSection({ incident, componentLabels }: CredentialImpactNotice): Section {
	const labelFor = (id: string) => clip(componentLabels.get(id) ?? "An unnamed service", 80);
	const groups = [
		["Confirmed to use this credential", "confirmed"],
		["Verified to use a different credential", "different-credential"],
		["Usage still being checked", "unknown"],
	] as const;
	const lines = [`Evidence checked ${incident.observedAt.replace("T", " ").replace("Z", " UTC")}.`];
	for (const [heading, status] of groups) {
		const labels = new Set(
			incident.impact
				.filter((row) => row.dependency === status)
				.map((row) => labelFor(row.component)),
		);
		if (labels.size) lines.push(`${heading}: ${Array.from(labels).join(", ")}.`);
	}
	for (const row of incident.impact) {
		if (row.health === "reachable") lines.push(`${labelFor(row.component)} was reachable.`);
		if (row.health === "outage") lines.push(`${labelFor(row.component)} had a verified outage.`);
	}
	lines.push(
		IMPACT_ACTION[incident.nextAction],
		`Track incident: ${impactTrackLink(incident.issue)}`,
	);
	return { title: `Credential impact (${incident.issue})`, lines };
}

const SEVERITY_NAME: Record<string, string> = {
	critical: "Critical",
	high: "High",
	moderate: "Moderate",
	low: "Low",
	unknown: "Unknown",
};

const nameOf = (severity: string) => SEVERITY_NAME[severity] ?? "Unknown";
const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** `package@1.0.0 in package-lock.json` as `package@1.0.0`: the lockfile's path is not for email. */
export function subjectForEmail(subject: string): string {
	const at = subject.indexOf(" in ");
	return at > 0 && !subject.slice(0, at).includes(" ") ? subject.slice(0, at) : subject;
}

function describe(finding: Told): string {
	if (finding.credentialImpact) {
		const { incident } = finding.credentialImpact;
		return `${IMPACT_HEADLINE[incident.state]} (${incident.issue})`;
	}
	const where = [subjectForEmail(finding.subject), finding.connection]
		.map((part) => clip(part, 80))
		.filter((part, index, all) => part && all.indexOf(part) === index)
		.join(", ");
	return `${clip(finding.title, 120)} (${where})`;
}

/** Severities with counts, most severe first: `2 critical, 1 high`. */
export function severityCounts(findings: readonly { severity: string }[]): string {
	const counts = new Map<string, number>();
	for (const { severity } of findings) counts.set(severity, (counts.get(severity) ?? 0) + 1);
	return ["critical", "high", "moderate", "low", "unknown"]
		.filter((severity) => counts.has(severity))
		.map((severity) => `${counts.get(severity)} ${severity}`)
		.join(", ");
}

interface Links {
	/** Findings. Undefined when the deployment has no public address to link to. */
	open?: string | undefined;
	unsubscribe?: string | undefined;
}

function footerFor(reason: string, links: Links) {
	const footer = `${reason} You can change this in the workspace's notification settings.`;
	return links.unsubscribe
		? { footer, footerLink: { label: "Unsubscribe from these emails", url: links.unsubscribe } }
		: { footer };
}

/** One workspace's new critical and high findings, after a scan. */
export function alertEmail({
	workspace,
	findings,
	links,
}: {
	workspace: string;
	findings: readonly Told[];
	links: Links;
}): Message {
	const name = clip(workspace, 60);
	const counts = severityCounts(findings);
	const listed = findings.slice(0, ALERT_LISTED);
	const sections: Section[] = [];
	for (const severity of ["critical", "high"]) {
		const lines = listed.filter((one) => one.severity === severity).map(describe);
		if (lines.length > 0) sections.push({ title: nameOf(severity), lines });
	}
	for (const finding of listed) {
		if (finding.credentialImpact) sections.push(impactSection(finding.credentialImpact));
	}
	const more = findings.length - listed.length;
	if (more > 0) {
		sections.push({ title: `And ${plural(more, "more")}`, lines: ["Findings lists all of them."] });
	}
	const incident = findings.length === 1 ? findings[0]?.credentialImpact?.incident : undefined;
	const headline = incident ? IMPACT_HEADLINE[incident.state] : "New serious findings";
	const action = incident
		? { label: "Open the Track incident", url: impactTrackLink(incident.issue) }
		: links.open && { label: "Open Findings", url: links.open };
	return compose({
		subject: incident
			? `${name}: ${headline}`
			: `${name}: ${plural(findings.length, "new serious finding")} (${counts})`,
		heading: headline,
		body: [
			incident
				? `${headline}. Guard recorded the following impact for ${name}.`
				: `Guard found ${plural(findings.length, "new critical or high finding")} in ${name}: ${counts}.`,
		],
		sections,
		...(action && { action }),
		...footerFor(`You get this because findings like these are sent to you in ${name}.`, links),
	});
}

/** The Monday summary of one workspace. */
export function digestEmail({
	workspace,
	numbers,
	newest,
	links,
}: {
	workspace: string;
	numbers: DigestNumbers;
	/** A few of the week's new findings, most severe first. */
	newest: readonly Told[];
	links: Links;
}): Message {
	const name = clip(workspace, 60);
	const open = ["critical", "high", "moderate", "low", "unknown"]
		.map((severity) => [severity, numbers.open[severity] ?? 0] as const)
		.filter(([, count]) => count > 0);
	const totalOpen = open.reduce((sum, [, count]) => sum + count, 0);
	const sections: Section[] = [
		{
			title: "Open now",
			lines:
				totalOpen === 0
					? ["Nothing is open."]
					: open.map(([severity, count]) => `${nameOf(severity)}: ${count}`),
		},
		{
			title: "This week",
			lines: [`New: ${numbers.raised}`, `Resolved: ${numbers.resolved}`],
		},
	];
	if (newest.length > 0) {
		sections.push({ title: "Newest findings", lines: newest.map(describe) });
	}
	if (numbers.traffic) {
		sections.push({
			title: "Traffic, the last 7 days",
			lines: [
				`Stopped by the WAF and bot features: ${numbers.traffic.stopped.toLocaleString("en-US")}`,
				`Challenged: ${numbers.traffic.challenged.toLocaleString("en-US")}`,
			],
		});
	}
	return compose({
		subject: `${name}: your weekly Guard summary`,
		heading: "Your week in Guard",
		body: [
			totalOpen === 0
				? `Nothing is open in ${name}.`
				: `${plural(totalOpen, "finding")} ${totalOpen === 1 ? "is" : "are"} open in ${name}.`,
		],
		sections,
		...(links.open && { action: { label: "Open Findings", url: links.open } }),
		...footerFor(`You get this summary every Monday for ${name}.`, links),
	});
}
