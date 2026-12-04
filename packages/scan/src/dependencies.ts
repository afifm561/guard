import { UnsupportedLockfileError } from "./errors";
import {
	branchHead,
	getRepository,
	type LockfileEntry,
	listFiles,
	MAX_LOCKFILE_BYTES,
	type Repository,
	type RepositoryName,
	readBlob,
} from "./github";
import type { FetchOptions } from "./http";
import { type InstalledPackage, lockfileFormat, parseLockfile } from "./lockfiles";
import {
	MAX_OPS_INCIDENT_BYTES,
	MAX_OPS_INCIDENT_FILES,
	type OpsIncident,
	opsIncidentFileId,
	parseOpsIncident,
} from "./ops-incidents";
import { findVulnerablePackages, type VulnerablePackage } from "./osv";

export type LockfileScan =
	| {
			readonly path: string;
			readonly format: LockfileEntry["format"];
			readonly packages: number;
			readonly vulnerable: readonly VulnerablePackage[];
	  }
	| {
			readonly path: string;
			readonly format: LockfileEntry["format"];
			readonly unreadable: string;
	  };

export type OpsIncidentScan =
	| { readonly path: string; readonly incident: OpsIncident; readonly material: string }
	| { readonly path: string; readonly unreadable: string };

export interface RepositoryScan {
	readonly repository: Repository;
	/** The commit of the default branch that was read. */
	readonly commit: string;
	readonly lockfiles: readonly LockfileScan[];
	/** Lockfiles skipped for their size. */
	readonly tooLarge: readonly string[];
	/** Validated Ops impact projections in `.gateweave/ops-incidents/`, or why one was not read. */
	readonly incidents: readonly OpsIncidentScan[];
	/** Incident projections skipped because there were more than the bounded number. */
	readonly incidentsSkipped: readonly string[];
	/** GitHub listed only part of the repository's files. */
	readonly truncated: boolean;
}

/**
 * Reads every lockfile on a repository's default branch and checks its packages against OSV.
 * Packages shared by several lockfiles are looked up once. A lockfile Guard cannot read is
 * reported as such instead of failing the scan; a failure to reach GitHub or OSV throws.
 */
export async function scanRepository(
	name: RepositoryName,
	token: string,
	options: FetchOptions = {},
): Promise<RepositoryScan> {
	const repository = await getRepository(name, token, options);
	const commit = await branchHead(repository, repository.defaultBranch, token, options);
	const list = await listFiles(repository, commit, token, options);
	const lockfileEntries = list.files.flatMap((file) => {
		const format = lockfileFormat(file.path);
		return format === null ? [] : [{ ...file, format }];
	});
	const incidentEntries = list.files.filter(
		(file) => opsIncidentFileId(file.path) !== null && file.size <= MAX_OPS_INCIDENT_BYTES,
	);

	const parsed: {
		entry: LockfileEntry;
		packages?: readonly InstalledPackage[];
		unreadable?: string;
	}[] = [];
	for (const entry of lockfileEntries.filter((file) => file.size <= MAX_LOCKFILE_BYTES)) {
		const text = await readBlob(repository, entry.sha, token, options);
		try {
			parsed.push({ entry, packages: parseLockfile(entry.path, text).packages });
		} catch (error) {
			if (!(error instanceof UnsupportedLockfileError)) throw error;
			parsed.push({ entry, unreadable: error.message });
		}
	}

	const all = parsed.flatMap(({ packages }) => packages ?? []);
	const vulnerable = all.length > 0 ? await findVulnerablePackages(all, options) : [];

	const lockfiles = parsed.map(({ entry, packages, unreadable }): LockfileScan => {
		if (packages === undefined) {
			return { path: entry.path, format: entry.format, unreadable: unreadable ?? "" };
		}
		const installed = new Set(packages.map((item) => `${item.name}@${item.version}`));
		return {
			path: entry.path,
			format: entry.format,
			packages: packages.length,
			vulnerable: vulnerable.flatMap((found) => {
				const versions = found.versions.filter(({ version }) =>
					installed.has(`${found.name}@${version}`),
				);
				return versions.length > 0 ? [{ ...found, versions }] : [];
			}),
		};
	});

	return {
		repository,
		commit,
		lockfiles,
		tooLarge: lockfileEntries
			.filter((entry) => entry.size > MAX_LOCKFILE_BYTES)
			.map((entry) => entry.path),
		incidents: await Promise.all(
			incidentEntries
				.slice(0, MAX_OPS_INCIDENT_FILES)
				.map(async (entry): Promise<OpsIncidentScan> => {
					const parsed = parseOpsIncident(
						entry.path,
						await readBlob(repository, entry.sha, token, options, MAX_OPS_INCIDENT_BYTES),
					);
					return "incident" in parsed
						? { path: entry.path, incident: parsed.incident, material: parsed.material }
						: { path: entry.path, unreadable: parsed.error };
				}),
		),
		incidentsSkipped: incidentEntries.slice(MAX_OPS_INCIDENT_FILES).map((entry) => entry.path),
		truncated: list.truncated,
	};
}
