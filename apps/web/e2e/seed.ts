// Seeds a workspace's core rows (a connection, its protection zones, findings and traffic counts)
// straight into the end-to-end database, so the core surfaces render their real states in a
// browser without a Cloudflare account. The rows are what a scan would have written, never
// anything a scan reads back: tokens stay dummy.
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const state = resolve(root, ".wrangler", "e2e-state");
const databaseCodes = new Set([
	"D1_ERROR",
	"D1_EXEC_ERROR",
	"SQLITE_BUSY",
	"SQLITE_BUSY_RECOVERY",
	"SQLITE_BUSY_SNAPSHOT",
	"SQLITE_BUSY_TIMEOUT",
	"SQLITE_CANTOPEN",
	"SQLITE_CONSTRAINT",
	"SQLITE_CORRUPT",
	"SQLITE_ERROR",
	"SQLITE_FULL",
	"SQLITE_IOERR",
	"SQLITE_LOCKED",
	"SQLITE_LOCKED_SHAREDCACHE",
	"SQLITE_LOCKED_VTAB",
	"SQLITE_READONLY",
]);

function run(operation: string, sql: string): string {
	const { status, signal, error, stdout, stderr } = spawnSync(
		process.execPath,
		[
			resolve(root, "node_modules/wrangler/bin/wrangler.js"),
			...["d1", "execute", "DB", "--local", "--persist-to", state, "--command", sql, "--json"],
		],
		{ cwd: root, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
	);
	if (error || status !== 0) {
		// Playwright prints thrown errors. Keep the command and raw process output out of them.
		// Wrangler can report errors on stdout in JSON mode.
		const codes = `${stdout ?? ""}\n${stderr ?? ""}`.match(/\b(?:D1|SQLITE)_[A-Z0-9_]+\b/g);
		const recognized = new Set(codes?.filter((code) => databaseCodes.has(code)));
		throw new Error(
			`Wrangler local D1 ${operation} failed (exit code: ${status ?? "none"}, signal: ${signal ?? "none"}, database codes: ${[...recognized].join(", ") || "none recognized"})`,
		);
	}
	return stdout;
}

function esc(value: string): string {
	return `'${value.replace(/'/g, "''")}'`;
}

/** The organization id of the workspace the test just created, by its slug. */
export function organizationOf(slug: string): string {
	const stdout = run(
		"organization lookup",
		`SELECT id FROM organization WHERE slug = ${esc(slug)}`,
	);
	let out: { results?: { id?: string }[] } | { results?: { id?: string }[] }[];
	try {
		out = JSON.parse(stdout);
	} catch {
		throw new Error("Wrangler local D1 organization lookup returned invalid JSON");
	}
	const result = Array.isArray(out) ? out[0] : out;
	const id = result?.results?.[0]?.id;
	if (typeof id !== "string" || !id) {
		throw new Error("Wrangler local D1 organization lookup found no workspace");
	}
	return id;
}

/** One Cloudflare connection with a zone in each core surface, as a finished scan leaves them. */
export function seedCoreRows(organizationId: string): void {
	// Tests share one database per run: every call seeds its own connection and zone.
	const suffix = Math.random().toString(36).slice(2, 8);
	const now = Date.now();
	const day = new Date(now - 86400_000).toISOString().slice(0, 10);
	const dayBefore = new Date(now - 2 * 86400_000).toISOString().slice(0, 10);
	const conn = `e2e-conn-${suffix}`;
	const zone = `e2ezone-${suffix}`;
	run(
		"core seed",
		`
INSERT INTO connection (id, organization_id, kind, target, name, token_sealed, token_hint, added_by, added_at, next_scan_at, last_scan_outcome, traffic_outcome)
VALUES ('${conn}', '${organizationId}', 'cloudflare', 'e2e-account', 'E2E account', 'dummy-sealed', '1234', 'e2e', ${now}, ${now + 3600_000}, 'ok', 'ok');
INSERT INTO protection_zone (connection_id, organization_id, zone_id, name, plan, read_at, custom_state, managed_state, managed_rulesets, rate_limit_state, rate_limit_total, rate_limit_enabled, bot_state, bot_fight_mode, security_level_state, security_level)
VALUES ('${conn}', '${organizationId}', '${zone}', 'example-e2e.com', 'free', ${now}, 'ok', 'ok', '[{"id":"rs1","name":"Managed","enabled":true}]', 'ok', 3, 2, 'ok', 1, 'ok', 'medium');
INSERT INTO finding (id, organization_id, connection_id, fingerprint, source, severity, kind, subject, title, url, first_seen_at, last_seen_at, raised_at)
VALUES
  ('e2e-f1-${suffix}', '${organizationId}', '${conn}', 'fp1-${suffix}', 'cloudflare', 'high', 'insecure_tls', 'example-e2e.com', 'E2E finding: TLS 1.0 still on', 'https://example.com/1', ${now}, ${now}, ${now}),
  ('e2e-f2-${suffix}', '${organizationId}', '${conn}', 'fp2-${suffix}', 'cloudflare', 'low', 'slow_tls', 'example-e2e.com', 'E2E finding: minor cipher note', 'https://example.com/2', ${now}, ${now}, ${now});
INSERT INTO traffic_zone (connection_id, organization_id, zone_id, name, plan, first_day, last_day, seen_at)
VALUES ('${conn}', '${organizationId}', '${zone}', 'example-e2e.com', 'free', '${dayBefore}', '${day}', ${now});
INSERT INTO traffic_count (connection_id, organization_id, zone_id, day, dimension, key, action, source, count) VALUES
  ('${conn}', '${organizationId}', '${zone}', '${day}', 'action', 'block', 'block', 'waf', 42),
  ('${conn}', '${organizationId}', '${zone}', '${day}', 'action', 'challenge', 'challenge', 'botfightmode', 7),
  ('${conn}', '${organizationId}', '${zone}', '${day}', 'host', 'example-e2e.com', 'block', '', 42),
  ('${conn}', '${organizationId}', '${zone}', '${dayBefore}', 'action', 'block', 'block', 'waf', 30);
`,
	);
}
