import { createFileRoute, Link, notFound, useRouter } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import { toast } from "sonner";
import { LiveButton } from "#/components/live-button";
import { Button } from "#/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "#/components/ui/dialog";
import { Input } from "#/components/ui/input";
import { Label } from "#/components/ui/label";
import { isAdminRole, useMyRole, useWorkspace } from "#/components/workspace/context";
import { Notice } from "#/components/workspace/notice";
import {
	changeFindings,
	FINDINGS_PER_PAGE,
	FindingFilters,
	type FindingSeverity,
	type FindingSource,
	type FindingStatus,
	type FindingView,
	getFindings,
	MAX_DISMISS_REASON,
	SEVERITIES,
	SOURCES,
	STATUSES,
} from "#/lib/connections";
import { formatDateTime, formatRelative } from "#/lib/dates";
import { getIncidents, type IncidentView } from "#/lib/incidents";
import { FINDINGS_SEEN_EVENT, isNewSince } from "#/lib/new-findings";
import { formatNumber } from "#/lib/numbers";
import { useDocumentTitle } from "#/lib/title";
import { safeTrackHref, type TrackStatusView } from "#/lib/track";
import { cn } from "#/lib/utils";

/** Everything this screen says, in one place, so it can be translated without hunting for it. */
const TEXT = {
	title: "Findings",
	empty: "No findings yet.",
	hint: "Connect a Cloudflare account or a GitHub repository to start.",
	toConnections: "Connections",
	missing: "Page not found",
	missingHint: "Check the address, or go back to your workspace.",
	noOpen: "No open findings.",
	noOpenHint: "Everything Guard reads from your connections is in order.",
	noMatch: "No findings match.",
	noMatchHint: "Try other filters.",
	filters: "Filters",
	severity: "Severity",
	source: "Source",
	status: "Status",
	any: "Any",
	severities: {
		critical: "Critical",
		high: "High",
		moderate: "Moderate",
		low: "Low",
		unknown: "Unknown",
	} satisfies Record<FindingSeverity, string>,
	sources: { cloudflare: "Cloudflare", dependency: "Dependencies" } satisfies Record<
		FindingSource,
		string
	>,
	statuses: { open: "Open", resolved: "Resolved", dismissed: "Dismissed" } satisfies Record<
		FindingStatus,
		string
	>,
	showing: (first: string, last: string, total: string) => `Showing ${first}–${last} of ${total}.`,
	count: (total: string) => `${total} found.`,
	pages: "Pages",
	previous: "Previous",
	next: "Next",
	page: (page: string) => `Page ${page}`,
	firstSeen: (when: string) => `First seen ${when}`,
	connection: (name: string) => `From ${name}`,
	fixedIn: (version: string) => `Fixed in ${version}`,
	noFix: "No fix is known for every version installed.",
	openIn: { cloudflare: "Open in Cloudflare", dependency: "Read the advisory" } satisfies Record<
		FindingSource,
		string
	>,
	dismiss: "Dismiss",
	dismissTitle: "Dismiss this finding?",
	dismissBody:
		"It stays out of the open list, whatever later scans see, until someone un-dismisses it. Say why, so the next person knows.",
	reasonLabel: "Reason",
	reasonHint: (max: string) => `Up to ${max} characters.`,
	cancel: "Cancel",
	dismissed: "Finding dismissed.",
	undismiss: "Un-dismiss",
	undismissed: "Finding is back in the list.",
	dismissedWhy: (reason: string) => `Dismissed: ${reason}`,
	resolvedNote: "No longer seen by Guard.",
	new: "New",
	newHint: "Raised since you last opened Findings",
	incidents: "Credential incidents",
	incidentDelivery: {
		sending: "Delivery is in progress.",
		accepted: "Impact update delivered.",
		failed: "Impact update could not be delivered.",
		ambiguous: "Delivery outcome is ambiguous; it is not retried automatically.",
		no_recipients: "No one in this workspace is subscribed to serious security impact updates.",
	},
	incidentRecipients: (accepted: string, recipients: string) =>
		`${accepted} of ${recipients} recipients accepted`,
	incidentConflict:
		"Changed facts were seen under this same version, so this evidence is conflicted.",
	observedAt: (when: string) => `Observed ${when}`,
	nextAction: (action: string) => `Next action: ${action}`,
	differentCredential: "Where a different credential was confirmed",
	unresolvedExposure: (exposure: string) => `Unresolved exposure: ${exposure}`,
	evidence: "Evidence",
	fileInTrack: "File in Track",
	filing: "Filing in Track…",
	openInTrack: (key: string) => `Open ${key} in Track`,
	openInTrackNoKey: "Open in Track",
	proposed: "Proposed in Track, waiting for a person",
	askFix: "Ask Agents for a fix",
	fixAsked:
		"Agents was asked for a fix. Its trigger in Track takes it from there, and the pull request shows on the Track issue.",
	filed: (key: string) => `Filed as ${key} in Track.`,
	filedProposed: "Proposed in Track. A person there has to accept it first.",
	fixSent: "Agents asked. Its trigger takes it from there.",
	fixWaiting: "Track keeps the label as a proposal for a person to accept first.",
	connectTrackMember: "Ask an admin to connect Gateweave Track to file findings there.",
	connectTrackAdmin: "Connect Gateweave Track to file findings there.",
	toTrackSettings: "Settings",
};

export const Route = createFileRoute("/$workspace/findings")({
	validateSearch: FindingFilters,
	loaderDeps: ({ search }) => ({ filters: search }),
	loader: async ({ params, deps }) => {
		const [page, incidents] = await Promise.all([
			getFindings({ data: { slug: params.workspace, filters: deps.filters } }),
			getIncidents({ data: params.workspace }),
		]);
		if (!page) throw notFound();
		return { ...page, incidents: incidents ?? [] };
	},
	component: FindingsPage,
	notFoundComponent: () => <Notice title={TEXT.missing}>{TEXT.missingHint}</Notice>,
});

const SEVERITY_STYLE: Record<FindingSeverity, string> = {
	critical: "bg-destructive text-destructive-foreground",
	high: "bg-destructive/15 text-destructive",
	moderate: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
	low: "bg-muted text-muted-foreground",
	unknown: "bg-muted text-muted-foreground",
};

function FindingsPage() {
	useDocumentTitle(TEXT.title);
	const page = Route.useLoaderData();
	const { slug } = useWorkspace();
	const filters = Route.useSearch();
	const navigate = Route.useNavigate();
	// What was new when this page opened stays marked while it is open, through filters and
	// dismissals. Leaving and coming back starts from what was seen by then.
	const [seenAt] = useState(page.seenAt);

	// Opening Findings is what clears the badge. It is said once the page is on screen, not in the
	// loader, which also runs when a link is only hovered.
	// biome-ignore lint/correctness/useExhaustiveDependencies: once per opening, by design.
	useEffect(() => {
		void changeFindings(slug, { action: "seen", at: page.loadedAt }).then((result) => {
			if (result.ok) window.dispatchEvent(new Event(FINDINGS_SEEN_EVENT));
		});
	}, []);

	if (!page.hasConnections) {
		return (
			<div className="mx-auto max-w-4xl space-y-6 px-4 py-10 sm:px-6">
				<h1 className="text-xl font-semibold tracking-tight">{TEXT.title}</h1>
				<Notice
					title={TEXT.empty}
					action={
						<Button asChild variant="outline">
							<Link to="/$workspace/connections" params={{ workspace: slug }}>
								{TEXT.toConnections}
							</Link>
						</Button>
					}
				>
					{TEXT.hint}
				</Notice>
			</div>
		);
	}

	const status = filters.status ?? "open";
	const filtered = filters.severity !== undefined || filters.source !== undefined;
	const pageNumber = page.page;
	const first = (pageNumber - 1) * FINDINGS_PER_PAGE + 1;
	const last = (pageNumber - 1) * FINDINGS_PER_PAGE + page.findings.length;
	const hasPrevious = pageNumber > 1;
	const hasNext = last < page.total;
	const searchPage = (page: number) => (page > 1 ? page : undefined);
	return (
		<div className="mx-auto max-w-4xl space-y-6 px-4 py-10 sm:px-6">
			<h1 className="text-xl font-semibold tracking-tight">{TEXT.title}</h1>
			<form className="flex flex-wrap gap-4" aria-label={TEXT.filters}>
				<Filter
					label={TEXT.severity}
					value={filters.severity ?? ""}
					options={SEVERITIES.map((value) => [value, TEXT.severities[value]])}
					onChange={(value) =>
						navigate({
							search: (prev) => ({
								...prev,
								severity: (value || undefined) as FindingSeverity | undefined,
								page: undefined,
							}),
						})
					}
				/>
				<Filter
					label={TEXT.source}
					value={filters.source ?? ""}
					options={SOURCES.map((value) => [value, TEXT.sources[value]])}
					onChange={(value) =>
						navigate({
							search: (prev) => ({
								...prev,
								source: (value || undefined) as FindingSource | undefined,
								page: undefined,
							}),
						})
					}
				/>
				<Filter
					label={TEXT.status}
					value={status}
					options={STATUSES.map((value) => [value, TEXT.statuses[value]])}
					anyLabel={null}
					onChange={(value) =>
						navigate({
							search: (prev) => ({ ...prev, status: value as FindingStatus, page: undefined }),
						})
					}
				/>
			</form>
			{page.findings.length === 0 ? (
				<Notice title={status === "open" && !filtered ? TEXT.noOpen : TEXT.noMatch}>
					{status === "open" && !filtered ? TEXT.noOpenHint : TEXT.noMatchHint}
				</Notice>
			) : (
				<>
					<p className="text-sm text-muted-foreground">
						{page.total > page.findings.length
							? TEXT.showing(formatNumber(first), formatNumber(last), formatNumber(page.total))
							: TEXT.count(formatNumber(page.total))}
					</p>
					{!page.track.configured && !page.track.sourceMode && status === "open" && (
						<ConnectTrackLine />
					)}
					<ul className="divide-y rounded-lg border">
						{page.findings.map((finding) => (
							<FindingRow
								key={finding.id}
								finding={finding}
								isNew={isNewSince(finding, seenAt)}
								track={page.track}
							/>
						))}
					</ul>
					{(hasPrevious || hasNext) && (
						<nav aria-label={TEXT.pages} className="flex items-center justify-between text-sm">
							{hasPrevious ? (
								<Link
									to="/$workspace/findings"
									params={{ workspace: slug }}
									search={(prev) => ({ ...prev, page: searchPage(pageNumber - 1) })}
									className="underline underline-offset-2"
								>
									{TEXT.previous}
								</Link>
							) : (
								<span />
							)}
							<span className="text-muted-foreground">{TEXT.page(formatNumber(pageNumber))}</span>
							{hasNext ? (
								<Link
									to="/$workspace/findings"
									params={{ workspace: slug }}
									search={(prev) => ({ ...prev, page: pageNumber + 1 })}
									className="underline underline-offset-2"
								>
									{TEXT.next}
								</Link>
							) : (
								<span />
							)}
						</nav>
					)}
				</>
			)}
			<IncidentSection incidents={page.incidents} />
		</div>
	);
}

function IncidentSection({ incidents }: { incidents: IncidentView[] }) {
	if (incidents.length === 0) return null;
	return (
		<section className="space-y-3" aria-labelledby="incidents-heading">
			<h2 id="incidents-heading" className="text-lg font-semibold tracking-tight">
				{TEXT.incidents}
			</h2>
			<ul className="divide-y rounded-lg border">
				{incidents.map((incident) => {
					const delivery = incident.delivery;
					const outcome = delivery
						? TEXT.incidentDelivery[delivery.outcome as keyof typeof TEXT.incidentDelivery]
						: null;
					return (
						<li key={incident.incidentId} className="space-y-3 p-4">
							<div className="flex flex-wrap items-center gap-2">
								<span
									className={cn(
										"rounded px-1.5 py-0.5 text-xs font-medium",
										SEVERITY_STYLE[incident.severity as FindingSeverity],
									)}
								>
									{TEXT.severities[incident.severity as FindingSeverity]}
								</span>
								<p className="wrap-anywhere font-medium">{incident.incidentId}</p>
								<a
									href={incident.trackIssue}
									target="_blank"
									rel="noreferrer noopener"
									className="text-sm underline underline-offset-2"
								>
									{TEXT.openInTrackNoKey}
								</a>
							</div>
							<p className="wrap-anywhere text-sm">{incident.happened}</p>
							{incident.affectedServices.length > 0 && (
								<ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
									{incident.affectedServices.map((service) => (
										<li key={service}>{service}</li>
									))}
								</ul>
							)}
							{incident.differentCredentials.length > 0 && (
								<div className="space-y-1">
									<p className="text-sm font-medium">{TEXT.differentCredential}</p>
									<ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
										{incident.differentCredentials.map((place) => (
											<li key={place}>{place}</li>
										))}
									</ul>
								</div>
							)}
							{incident.unresolvedExposure && (
								<p className="wrap-anywhere text-sm">
									{TEXT.unresolvedExposure(incident.unresolvedExposure)}
								</p>
							)}
							<p className="wrap-anywhere text-sm">{TEXT.nextAction(incident.nextAction)}</p>
							{incident.evidence.length > 0 && (
								<p className="text-sm text-muted-foreground">
									{TEXT.evidence}:{" "}
									{incident.evidence.map((item, index) => (
										<span key={item.url}>
											{index > 0 && " · "}
											<a
												href={item.url}
												target="_blank"
												rel="noreferrer noopener"
												className="underline underline-offset-2"
											>
												{item.label}
											</a>
										</span>
									))}
								</p>
							)}
							{incident.versionConflict && (
								<p className="text-sm text-destructive">{TEXT.incidentConflict}</p>
							)}
							<p className="text-xs text-muted-foreground">
								{TEXT.observedAt(formatDateTime(incident.observedAt))}
								{outcome && delivery
									? ` · ${outcome} ${TEXT.incidentRecipients(formatNumber(delivery.accepted ?? 0), formatNumber(delivery.recipients ?? 0))}`
									: ""}
							</p>
						</li>
					);
				})}
			</ul>
		</section>
	);
}

function Filter({
	label,
	value,
	options,
	onChange,
	anyLabel = TEXT.any,
}: {
	label: string;
	value: string;
	options: (readonly [string, string])[];
	onChange: (value: string) => void;
	anyLabel?: string | null;
}) {
	const id = `filter-${label}`;
	return (
		<div className="space-y-1.5">
			<Label htmlFor={id}>{label}</Label>
			<select
				id={id}
				value={value}
				onChange={(event) => onChange(event.target.value)}
				className="flex h-9 rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
			>
				{anyLabel !== null && <option value="">{anyLabel}</option>}
				{options.map(([optionValue, optionLabel]) => (
					<option key={optionValue} value={optionValue}>
						{optionLabel}
					</option>
				))}
			</select>
		</div>
	);
}

/** Only an https address leaves the page: what scans stored is not trusted to be a link. */
function safeHref(url: string): string | null {
	try {
		return new URL(url).protocol === "https:" ? url : null;
	} catch {
		return null;
	}
}

/** One quiet line, not a button on every row, for a workspace that has not connected Track. */
function ConnectTrackLine() {
	const { slug } = useWorkspace();
	const canManage = isAdminRole(useMyRole());
	if (!canManage) return <p className="text-sm text-muted-foreground">{TEXT.connectTrackMember}</p>;
	return (
		<p className="text-sm text-muted-foreground">
			{TEXT.connectTrackAdmin}{" "}
			<Link
				to="/$workspace/settings/track"
				params={{ workspace: slug }}
				className="underline underline-offset-2"
			>
				{TEXT.toTrackSettings}
			</Link>
		</p>
	);
}

function FindingRow({
	finding,
	isNew,
	track,
}: {
	finding: FindingView;
	isNew: boolean;
	track: TrackStatusView;
}) {
	const { slug } = useWorkspace();
	const router = useRouter();
	const canManage = isAdminRole(useMyRole());
	const [dismissing, setDismissing] = useState(false);
	const href = safeHref(finding.url);

	async function undismiss() {
		const result = await changeFindings(slug, { action: "undismiss", id: finding.id });
		if (result.ok) toast.success(TEXT.undismissed);
		else toast.error(result.error);
		await router.invalidate();
	}

	async function inTrack(action: "file" | "ask-fix") {
		const result = await changeFindings(slug, { action, id: finding.id });
		if (!result.ok) toast.error(result.error);
		else if (action === "file") {
			const link = result.track;
			toast.success(
				link?.state === "proposed" ? TEXT.filedProposed : TEXT.filed(link?.key ?? "Track"),
			);
		} else toast.success(result.waiting ? TEXT.fixWaiting : TEXT.fixSent);
		await router.invalidate();
	}

	const open = finding.status === "open";
	const link = finding.track;
	const trackHref = safeTrackHref(link?.url ?? null);
	const askFix =
		open &&
		track.canAskFix &&
		finding.source === "dependency" &&
		finding.fixedVersion !== null &&
		link?.state !== "proposed" &&
		link?.state !== "filing" &&
		!link?.fixRequested;

	return (
		<li id={`finding-${finding.id}`} className="scroll-mt-4 space-y-2 p-4">
			<div className="flex flex-wrap items-start justify-between gap-3">
				<div className="min-w-0 space-y-1">
					<div className="flex flex-wrap items-center gap-2">
						<span
							className={cn(
								"rounded px-1.5 py-0.5 text-xs font-medium",
								SEVERITY_STYLE[finding.severity],
							)}
						>
							{TEXT.severities[finding.severity]}
						</span>
						{isNew && (
							<span
								title={TEXT.newHint}
								className="rounded bg-primary px-1.5 py-0.5 text-xs font-medium text-primary-foreground"
							>
								{TEXT.new}
							</span>
						)}
						<p className="wrap-anywhere font-medium">{finding.title}</p>
					</div>
					<p className="wrap-anywhere text-sm text-muted-foreground">{finding.subject}</p>
				</div>
				<div className="flex flex-wrap items-center gap-2">
					{href && (
						<Button asChild variant="outline" size="sm">
							<a href={href} target="_blank" rel="noreferrer noopener">
								{TEXT.openIn[finding.source]}
							</a>
						</Button>
					)}
					{link?.state === "filing" && (
						<span className="text-sm text-muted-foreground">{TEXT.filing}</span>
					)}
					{link && link.state !== "filing" && trackHref && (
						<Button asChild variant="outline" size="sm">
							<a href={trackHref} target="_blank" rel="noreferrer noopener">
								{link.state === "proposed"
									? TEXT.proposed
									: link.key
										? TEXT.openInTrack(link.key)
										: TEXT.openInTrackNoKey}
							</a>
						</Button>
					)}
					{link?.state === "proposed" && !trackHref && (
						<span className="text-sm text-muted-foreground">{TEXT.proposed}</span>
					)}
					{!link && open && track.configured && (
						<LiveButton variant="outline" size="sm" onClick={() => inTrack("file")}>
							{TEXT.fileInTrack}
						</LiveButton>
					)}
					{askFix && (
						<LiveButton variant="outline" size="sm" onClick={() => inTrack("ask-fix")}>
							{TEXT.askFix}
						</LiveButton>
					)}
					{canManage && finding.status !== "dismissed" && (
						<Button variant="outline" size="sm" onClick={() => setDismissing(true)}>
							{TEXT.dismiss}
						</Button>
					)}
					{canManage && finding.status === "dismissed" && (
						<LiveButton variant="outline" size="sm" onClick={undismiss}>
							{TEXT.undismiss}
						</LiveButton>
					)}
				</div>
			</div>
			{finding.remediation && <p className="wrap-anywhere text-sm">{finding.remediation}</p>}
			<p className="text-xs text-muted-foreground">
				{TEXT.connection(finding.connectionName)} ·{" "}
				<span title={formatDateTime(finding.firstSeenAt)}>
					{TEXT.firstSeen(formatRelative(finding.firstSeenAt))}
				</span>
				{finding.source === "dependency" &&
					` · ${finding.fixedVersion ? TEXT.fixedIn(finding.fixedVersion) : TEXT.noFix}`}
				{finding.status === "resolved" && ` · ${TEXT.resolvedNote}`}
			</p>
			{link?.fixRequested && (
				<p className="wrap-anywhere text-sm text-muted-foreground">{TEXT.fixAsked}</p>
			)}
			{finding.status === "dismissed" && finding.dismissReason && (
				<p className="wrap-anywhere text-sm text-muted-foreground">
					{TEXT.dismissedWhy(finding.dismissReason)}
				</p>
			)}
			{dismissing && <DismissDialog finding={finding} onClose={() => setDismissing(false)} />}
		</li>
	);
}

function DismissDialog({ finding, onClose }: { finding: FindingView; onClose: () => void }) {
	const { slug } = useWorkspace();
	const router = useRouter();
	const [reason, setReason] = useState("");
	const [pending, setPending] = useState(false);
	const [error, setError] = useState<string | null>(null);

	async function submit(event: FormEvent) {
		event.preventDefault();
		setPending(true);
		setError(null);
		const result = await changeFindings(slug, { action: "dismiss", id: finding.id, reason });
		setPending(false);
		if (!result.ok) {
			setError(result.error);
			return;
		}
		toast.success(TEXT.dismissed);
		await router.invalidate();
		onClose();
	}

	return (
		<Dialog open onOpenChange={(open) => !open && !pending && onClose()}>
			<DialogContent className="max-w-md">
				<form onSubmit={submit} className="space-y-4">
					<DialogHeader>
						<DialogTitle>{TEXT.dismissTitle}</DialogTitle>
						<DialogDescription>{TEXT.dismissBody}</DialogDescription>
					</DialogHeader>
					<p className="wrap-anywhere text-sm font-medium">{finding.title}</p>
					<div className="space-y-1.5">
						<Label htmlFor="dismiss-reason">{TEXT.reasonLabel}</Label>
						<Input
							id="dismiss-reason"
							value={reason}
							onChange={(event) => setReason(event.target.value)}
							maxLength={MAX_DISMISS_REASON}
							required
							autoComplete="off"
						/>
						<p className="text-xs text-muted-foreground">
							{TEXT.reasonHint(formatNumber(MAX_DISMISS_REASON))}
						</p>
					</div>
					{error && (
						<p role="alert" className="text-sm text-destructive">
							{error}
						</p>
					)}
					<DialogFooter className="gap-2">
						<Button type="button" variant="outline" onClick={onClose} disabled={pending}>
							{TEXT.cancel}
						</Button>
						<LiveButton type="submit" disabled={pending}>
							{TEXT.dismiss}
						</LiveButton>
					</DialogFooter>
				</form>
			</DialogContent>
		</Dialog>
	);
}
