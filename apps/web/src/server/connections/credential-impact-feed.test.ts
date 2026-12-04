import {
	type CredentialImpactIncident,
	parseCredentialImpactProjection,
	parseCredentialImpactSourceProjection,
	readCredentialImpactSource,
	readCredentialImpactSourceV2,
	UpstreamError,
} from "@gateweave/guard-scan";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDb, type Database } from "../db";
import { migratedD1 } from "../db/faulty-d1";
import { isSealer, sealerFor, toBase64 } from "../secrets";
import { scanCredentialImpactDue } from "./credential-impact-feed";
import { changeCredentialImpactFeed } from "./credential-impact-settings";
import { SCAN_LEASE_MS } from "./scan";
import { tokenPlace } from "./tokens";

vi.mock("@gateweave/guard-scan", async (original) => ({
	...(await original<typeof import("@gateweave/guard-scan")>()),
	readCredentialImpactSource: vi.fn(),
	readCredentialImpactSourceV2: vi.fn(),
}));

const readSource = vi.mocked(readCredentialImpactSource);
const readSourceV2 = vi.mocked(readCredentialImpactSourceV2);
const workspace = "impact-workspace";
const connection = "impact-connection";
const repositoryId = 42;
const token = "synthetic-connection-token";
const start = Date.UTC(2026, 11, 4, 12);
const hour = 60 * 60 * 1000;
const settings = {
	SECRETS_KEY: toBase64(new Uint8Array(32).fill(17)),
	GITHUB_API_URL: "https://github.example.test",
	CREDENTIAL_IMPACT_SOURCE: JSON.stringify({
		workspaceId: workspace,
		repositoryId,
		repository: "Owner/ops",
		componentLabels: { mail: "Mail", billing: "Billing" },
	}),
};

const incident: CredentialImpactIncident = {
	issue: "SEC-58",
	revision: 1,
	observedAt: "2026-12-04T11:30:00Z",
	severity: "critical",
	state: "active-exposure",
	nextAction: "verify-consumers",
	impact: [
		{ component: "mail", dependency: "unknown", health: "reachable" },
		{ component: "billing", dependency: "different-credential", health: "unknown" },
	],
};

function source(...incidents: CredentialImpactIncident[]) {
	return {
		commit: "a".repeat(40),
		projection: parseCredentialImpactProjection({ version: 1, incidents }),
	};
}

let dispose: () => Promise<void>;
let db: Database;
let sealed: string;

async function seal(value: string) {
	const sealer = await sealerFor(settings, workspace);
	if (!isSealer(sealer)) throw new Error("Missing test sealer");
	return sealer.seal(tokenPlace(connection), value);
}

function setEnabled(enabled: boolean, now = start) {
	return changeCredentialImpactFeed(db, settings, workspace, connection, enabled, now);
}

function feedRow() {
	return db.$client
		.prepare("SELECT binding_id, next_scan_at, scan_started_at FROM credential_impact_feed")
		.first<{ binding_id: string; next_scan_at: number; scan_started_at: number | null }>();
}

async function revisions() {
	return (
		await db.$client
			.prepare(
				`SELECT issue_key, revision, source_incident_id, source_revision, material_hash, notice_state, report_json
				FROM credential_impact_revision ORDER BY issue_key, revision`,
			)
			.all<{
				issue_key: string;
				revision: number;
				source_incident_id: string | null;
				source_revision: number | null;
				material_hash: string;
				notice_state: string;
				report_json: string;
			}>()
	).results;
}

function finding() {
	return db.$client
		.prepare("SELECT * FROM finding WHERE subject = ?1")
		.bind(incident.issue)
		.first();
}

beforeEach(async () => {
	readSource.mockReset();
	readSourceV2.mockReset();
	const storage = await migratedD1("credential-impact-feed");
	dispose = storage.dispose;
	db = createDb(storage.d1);
	sealed = await seal(token);
	await db.$client.batch([
		db.$client
			.prepare(
				"INSERT INTO organization (id, name, slug, created_at) VALUES (?1, 'Pilot', 'pilot', ?2)",
			)
			.bind(workspace, start),
		db.$client
			.prepare(
				`INSERT INTO connection (id, organization_id, kind, target, github_repository_id, name,
					token_sealed, token_hint, added_by, added_at, next_scan_at)
				VALUES (?1, ?2, 'github', 'owner/ops', ?3, 'Pilot', ?4, 'test', 'actor', ?5, ?5)`,
			)
			.bind(connection, workspace, repositoryId, sealed, start),
	]);
});

afterEach(async () => {
	await dispose();
	vi.restoreAllMocks();
});

describe("scanCredentialImpactDue", () => {
	it("adopts a mapped v2 journal without duplicating a legacy material update", async () => {
		const { issue, ...facts } = incident;
		const incidentId = `inc-${"1".repeat(32)}`;
		const v2Settings = (legacyRevision: number, trackIssue = issue) => ({
			...settings,
			CREDENTIAL_IMPACT_SOURCE: JSON.stringify({
				...JSON.parse(settings.CREDENTIAL_IMPACT_SOURCE),
				projectionV2: { [incidentId]: { issue: trackIssue, legacyRevision } },
			}),
		});
		const v2 = {
			...facts,
			impact: facts.impact.map((row) =>
				row.dependency === "different-credential"
					? {
							...row,
							verifiedRuns: [
								{
									repository: "example/build",
									runId: "2",
									from: "2026-12-03T11:00:00Z",
									to: "2026-12-03T11:15:00Z",
								},
							],
						}
					: row,
			),
			incidentId,
			observationId: `obs-${"2".repeat(32)}`,
			materialRevision: 1,
		};
		const candidate = (...incidents: unknown[]) => ({
			commit: "b".repeat(40),
			projection: parseCredentialImpactSourceProjection({ version: 2, incidents }),
		});
		const changed = {
			...v2,
			observationId: `obs-${"3".repeat(32)}`,
			revision: 2,
			materialRevision: 2,
			state: "resolved",
			nextAction: "close",
		};
		await setEnabled(true);
		readSource
			.mockResolvedValueOnce(source({ ...incident, revision: 4 }))
			.mockResolvedValueOnce(source({ ...incident, revision: 9 }));
		await scanCredentialImpactDue({ db, settings }, start);
		const legacyFinding = await finding();

		readSourceV2
			.mockResolvedValueOnce(candidate({ ...changed, revision: 4 }))
			.mockResolvedValueOnce(candidate(v2))
			.mockResolvedValueOnce(candidate(v2))
			.mockResolvedValueOnce(candidate({ ...changed, observedAt: "2026-12-03T11:30:00Z" }))
			.mockResolvedValueOnce(
				candidate(changed, {
					...v2,
					incidentId: `inc-${"4".repeat(32)}`,
					observationId: `obs-${"4".repeat(32)}`,
				}),
			)
			.mockResolvedValueOnce(candidate(changed))
			.mockResolvedValueOnce(candidate(v2))
			.mockResolvedValueOnce(candidate(changed))
			.mockResolvedValueOnce(candidate(v2));
		const scan = (slot: number, options = v2Settings(4)) =>
			scanCredentialImpactDue({ db, settings: options }, start + slot * hour);
		expect(await scan(1, v2Settings(3))).toEqual({ scanned: 1, failed: 0 });
		expect((await revisions()).map(({ revision }) => revision)).toEqual([4]);
		expect(await scan(2)).toEqual({ scanned: 1, failed: 0 });
		expect(await finding()).toEqual(legacyFinding);
		expect(await scan(3)).toEqual({ scanned: 1, failed: 0 });
		expect(await scan(4)).toEqual({ scanned: 1, failed: 0 });
		expect(await scan(5)).toEqual({ scanned: 1, failed: 1 });
		expect(await finding()).toEqual(legacyFinding);
		expect(await scan(6)).toEqual({ scanned: 1, failed: 0 });
		expect(await scan(7, v2Settings(6))).toEqual({ scanned: 1, failed: 0 });
		expect(await scan(8, v2Settings(0, issue.replace(/\d+$/, "999999")))).toEqual({
			scanned: 1,
			failed: 0,
		});
		expect(await scan(9)).toEqual({ scanned: 1, failed: 0 });
		expect(await scan(10, settings)).toEqual({ scanned: 1, failed: 0 });
		expect(readSource).toHaveBeenCalledTimes(2);
		expect(readSourceV2).toHaveBeenCalledTimes(9);
		expect(await finding()).toMatchObject({ id: legacyFinding?.id, track_issue_key: issue });
		const history = await revisions();
		expect(history.map(({ revision, notice_state }) => [revision, notice_state])).toEqual([
			[4, "pending"],
			[5, "quiet"],
			[6, "pending"],
		]);
		expect(history.map(({ issue_key }) => issue_key)).toEqual([issue, issue, issue]);
		expect(
			history.map(({ source_incident_id, source_revision }) => [
				source_incident_id,
				source_revision,
			]),
		).toEqual([
			[null, null],
			[incidentId, 1],
			[incidentId, 2],
		]);
		expect(history.every(({ report_json }) => !report_json.includes(incidentId))).toBe(true);
	});

	it("requires an opted-in, due workspace and an exact repo before opening the token", async () => {
		expect(await scanCredentialImpactDue({ db, settings }, start)).toEqual({
			scanned: 0,
			failed: 0,
		});
		expect(await setEnabled(true, start + hour)).toBe(true);
		expect(await scanCredentialImpactDue({ db, settings }, start)).toEqual({
			scanned: 0,
			failed: 0,
		});
		expect(await scanCredentialImpactDue({ db, settings: {} }, start + hour)).toEqual({
			scanned: 0,
			failed: 0,
		});
		await db.$client.prepare("UPDATE connection SET github_repository_id = 43").run();
		expect(await scanCredentialImpactDue({ db, settings }, start + hour)).toEqual({
			scanned: 0,
			failed: 0,
		});
		expect(readSource).not.toHaveBeenCalled();
		expect(await feedRow()).toMatchObject({ scan_started_at: null, next_scan_at: start + hour });
	});

	it("records monotonic revisions, queues active and material changes, and retains missing issues", async () => {
		await setEnabled(true);
		const verifiedRun = {
			repository: "Example/build",
			runId: "2",
			from: "2026-12-04T12:00:00Z",
			to: "2026-12-04T12:15:00Z",
		};
		const changed: CredentialImpactIncident = {
			...incident,
			revision: 3,
			impact: [
				{ component: "mail", dependency: "unknown", health: "outage" },
				{ component: "billing", dependency: "different-credential", health: "unknown" },
			],
		};
		const resolved = { ...changed, revision: 4, state: "resolved", nextAction: "close" } as const;
		readSource
			.mockResolvedValueOnce(source(incident))
			.mockResolvedValueOnce(source({ ...incident, severity: "high" }))
			.mockResolvedValueOnce(
				source({
					...incident,
					revision: 2,
					observedAt: "2026-12-04T12:30:00Z",
					impact: [...incident.impact]
						.reverse()
						.map((row) =>
							row.dependency === "different-credential"
								? { ...row, verifiedRuns: [verifiedRun] }
								: row,
						),
				}),
			)
			.mockResolvedValueOnce(source({ ...incident, state: "contained" }))
			.mockResolvedValueOnce(source())
			.mockRejectedValueOnce(
				new UpstreamError("github", "invalid_response", "Synthetic read failure"),
			)
			.mockResolvedValueOnce(source(changed))
			.mockResolvedValueOnce(source(resolved));

		expect(await scanCredentialImpactDue({ db, settings }, start)).toEqual({
			scanned: 1,
			failed: 0,
		});
		expect(readSource).toHaveBeenCalledWith({ owner: "Owner", name: "ops" }, repositoryId, token, {
			apiUrls: { github: settings.GITHUB_API_URL },
		});
		expect(await feedRow()).toMatchObject({ scan_started_at: null, next_scan_at: start + hour });
		const initial = await finding();
		expect(initial).toMatchObject({
			title: "An exposed credential is still active",
			source: "credential-incident",
			severity: "critical",
			track_state: "filed",
			track_issue_key: "SEC-58",
			track_issue_url: "https://track.gateweave.com/gateweave/issue/SEC-58",
			resolved_at: null,
		});
		const ordinaryScan = await db.$client
			.prepare("SELECT next_scan_at, scan_started_at FROM connection")
			.first();
		expect(ordinaryScan).toEqual({ next_scan_at: start, scan_started_at: null });
		for (let pass = 1; pass < 6; pass++) {
			expect(await scanCredentialImpactDue({ db, settings }, start + pass * hour)).toEqual({
				scanned: 1,
				failed: pass === 5 ? 1 : 0,
			});
			expect(await finding()).toEqual(initial);
		}
		const [first, quiet] = await revisions();
		expect(first).toMatchObject({ revision: 1, notice_state: "pending" });
		expect(quiet).toMatchObject({
			revision: 2,
			notice_state: "quiet",
			material_hash: first?.material_hash,
		});
		expect(quiet && JSON.parse(quiet.report_json)).toEqual({
			...incident,
			revision: 2,
			observedAt: "2026-12-04T12:30:00Z",
			impact: [
				{
					component: "billing",
					dependency: "different-credential",
					health: "unknown",
					verifiedRuns: [verifiedRun],
				},
				{ component: "mail", dependency: "unknown", health: "reachable" },
			],
		});

		expect(await scanCredentialImpactDue({ db, settings }, start + 6 * hour)).toEqual({
			scanned: 1,
			failed: 0,
		});
		expect(await finding()).toMatchObject({
			id: initial?.id,
			title: initial?.title,
			last_seen_at: start + 6 * hour,
			resolved_at: null,
		});
		expect((await revisions())[2]).toMatchObject({ revision: 3, notice_state: "pending" });
		expect(await scanCredentialImpactDue({ db, settings }, start + 7 * hour)).toEqual({
			scanned: 1,
			failed: 0,
		});
		expect(await finding()).toMatchObject({
			id: initial?.id,
			title: "A credential incident has been resolved",
			resolved_at: start + 7 * hour,
		});
		expect((await revisions())[3]).toMatchObject({ revision: 4, notice_state: "pending" });
	});

	it("keeps initial contained incidents quiet and queues a later state change", async () => {
		await setEnabled(true);
		readSource.mockResolvedValueOnce(source({ ...incident, state: "contained" }));
		readSource.mockResolvedValueOnce(source({ ...incident, revision: 2 }));
		await scanCredentialImpactDue({ db, settings }, start);
		expect(await finding()).toMatchObject({
			title: "A credential exposure has been contained",
			resolved_at: null,
		});
		await scanCredentialImpactDue({ db, settings }, start + hour);
		expect((await revisions()).map((row) => row.notice_state)).toEqual(["quiet", "pending"]);
	});

	it("fences an old fetch on re-enable even when the new feed is leased at the same millisecond", async () => {
		await setEnabled(true);
		const firstGeneration = await feedRow();
		const oldEntered = Promise.withResolvers<void>();
		const oldReply = Promise.withResolvers<ReturnType<typeof source>>();
		const newEntered = Promise.withResolvers<void>();
		const newReply = Promise.withResolvers<ReturnType<typeof source>>();
		readSource
			.mockImplementationOnce(() => {
				oldEntered.resolve();
				return oldReply.promise;
			})
			.mockImplementationOnce(() => {
				newEntered.resolve();
				return newReply.promise;
			});

		const oldRun = scanCredentialImpactDue({ db, settings }, start);
		await oldEntered.promise;
		expect(await scanCredentialImpactDue({ db, settings }, start)).toEqual({
			scanned: 0,
			failed: 0,
		});
		await setEnabled(false);
		await setEnabled(true);
		const newRun = scanCredentialImpactDue({ db, settings }, start);
		await newEntered.promise;
		const newGeneration = await feedRow();
		expect(newGeneration?.binding_id).not.toBe(firstGeneration?.binding_id);
		expect(newGeneration?.scan_started_at).toBe(start);
		oldReply.resolve(source({ ...incident, revision: 99 }));
		expect(await oldRun).toEqual({ scanned: 0, failed: 0 });
		expect(await feedRow()).toEqual(newGeneration);
		expect(await revisions()).toEqual([]);
		expect(await finding()).toBeNull();
		newReply.resolve(source(incident));
		expect(await newRun).toEqual({ scanned: 1, failed: 0 });
		expect((await revisions()).map((row) => row.revision)).toEqual([1]);
	});

	it("fences the sealed token after a fetch and allows the replacement after lease expiry", async () => {
		await setEnabled(true);
		const entered = Promise.withResolvers<void>();
		const reply = Promise.withResolvers<ReturnType<typeof source>>();
		readSource.mockImplementationOnce(() => {
			entered.resolve();
			return reply.promise;
		});
		const run = scanCredentialImpactDue({ db, settings }, start);
		await entered.promise;
		await db.$client
			.prepare("UPDATE connection SET token_sealed = ?1")
			.bind(await seal("replacement"))
			.run();
		reply.resolve(source(incident));
		expect(await run).toEqual({ scanned: 0, failed: 0 });
		expect(await feedRow()).toMatchObject({ scan_started_at: start, next_scan_at: start });
		expect(await finding()).toBeNull();
		expect(await revisions()).toEqual([]);
		readSource.mockResolvedValueOnce(source(incident));
		expect(await scanCredentialImpactDue({ db, settings }, start + SCAN_LEASE_MS + 1)).toEqual({
			scanned: 1,
			failed: 0,
		});
		expect(readSource.mock.calls[1]?.[2]).toBe("replacement");
		expect((await revisions()).map((row) => row.revision)).toEqual([1]);
	});

	it("rolls back the finding when its revision cannot be written and defers the feed", async () => {
		await setEnabled(true);
		await db.$client
			.prepare(
				"CREATE TRIGGER test_reject_revision BEFORE INSERT ON credential_impact_revision BEGIN SELECT RAISE(ABORT, 'fixture'); END",
			)
			.run();
		readSource.mockResolvedValueOnce(source(incident));
		const errorLog = vi.spyOn(console, "error").mockImplementation(() => undefined);
		expect(await scanCredentialImpactDue({ db, settings }, start)).toEqual({
			scanned: 1,
			failed: 1,
		});
		expect(await feedRow()).toMatchObject({ scan_started_at: null, next_scan_at: start + hour });
		expect(await finding()).toBeNull();
		expect(await revisions()).toEqual([]);
		expect(errorLog).toHaveBeenCalled();
	});
});
