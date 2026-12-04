/** What a workspace may see about one admitted Ops incident projection. */
export interface IncidentView {
	incidentId: string;
	version: string;
	severity: string;
	state: string;
	happened: string;
	affectedServices: string[];
	differentCredentials: string[];
	unresolvedExposure: string | null;
	nextAction: string;
	observedAt: number;
	evidence: { label: string; url: string }[];
	trackIssue: string;
	versionConflict: boolean;
	firstSeenAt: number;
	lastSeenAt: number;
	delivery: {
		outcome: string;
		recipients: number | null;
		accepted: number | null;
		failed: number | null;
		claimedAt: number | null;
		finishedAt: number | null;
	} | null;
}
