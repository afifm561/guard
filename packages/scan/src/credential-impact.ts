import { z } from "zod";
import { parseRepositoryName } from "./repository-name";

const utcTimestamp = z
	.string()
	.regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/)
	.refine((value) => {
		const time = Date.parse(value);
		const iso = value.length === 20 ? `${value.slice(0, -1)}.000Z` : value;
		return Number.isFinite(time) && new Date(time).toISOString() === iso;
	});

function boundedArray<Item extends z.ZodType>(item: Item, min: number, max: number) {
	// Check the count before visiting any entries.
	return z
		.custom<unknown[]>(
			(value) => Array.isArray(value) && value.length >= min && value.length <= max,
		)
		.pipe(z.array(item));
}

function unique(values: string[]) {
	return new Set(values).size === values.length;
}

const verifiedRunSchema = z.strictObject({
	repository: z
		.string()
		.max(140)
		.refine((value) => {
			const parsed = parseRepositoryName(value);
			return parsed !== null && value === `${parsed.owner}/${parsed.name}`;
		}),
	runId: z.string().regex(/^[1-9][0-9]{0,19}$/),
	from: utcTimestamp,
	to: utcTimestamp,
});

const impactSchema = z
	.strictObject({
		component: z
			.string()
			.max(64)
			.regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/),
		dependency: z.enum(["confirmed", "different-credential", "unknown"]),
		health: z.enum(["reachable", "outage", "unknown"]),
		verifiedRuns: boundedArray(verifiedRunSchema, 1, 3)
			.refine((runs) =>
				unique(runs.map(({ repository, runId }) => `${repository.toLowerCase()}/${runId}`)),
			)
			.optional(),
	})
	.refine(
		(row) =>
			!Object.hasOwn(row, "verifiedRuns") ||
			(row.dependency === "different-credential" && row.verifiedRuns !== undefined),
	);

const incidentFields = {
	observedAt: utcTimestamp,
	severity: z.enum(["high", "critical"]),
	state: z.enum(["active-exposure", "contained", "resolved"]),
	nextAction: z.enum([
		"verify-consumers",
		"verify-replacement",
		"revoke-old-credential",
		"review-activity",
		"close",
	]),
	impact: boundedArray(impactSchema, 1, 12).refine((entries) =>
		unique(entries.map(({ component }) => component)),
	),
};

function validRunWindows({
	observedAt,
	impact,
}: {
	observedAt: string;
	impact: z.infer<typeof impactSchema>[];
}) {
	const observedTime = Date.parse(observedAt);
	return impact.every(
		({ verifiedRuns }) =>
			verifiedRuns?.every(({ from, to }) => {
				const end = Date.parse(to);
				return Date.parse(from) <= end && end <= observedTime;
			}) ?? true,
	);
}

const incidentSchema = z
	.strictObject({
		...incidentFields,
		issue: z.string().regex(/^SEC-[1-9][0-9]{0,5}$/),
		revision: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
	})
	.refine(validRunWindows);

export const credentialImpactIncidentId = /^inc-[a-f0-9]{32}$/;
const sourceRevision = z.number().int().min(1).max(1000);
const trackKey = /^[a-z][a-z0-9]+-[1-9][0-9]*$/i;
const sourceIncidentSchema = z
	.strictObject({
		...incidentFields,
		incidentId: z.string().regex(credentialImpactIncidentId),
		observationId: z.string().regex(/^obs-[a-f0-9]{32}$/),
		revision: sourceRevision,
		materialRevision: sourceRevision,
	})
	.refine(validRunWindows)
	.refine(({ revision, materialRevision }) => materialRevision <= revision)
	.refine(({ impact }) =>
		impact.every(
			({ component, dependency, verifiedRuns }) =>
				!trackKey.test(component) &&
				(dependency !== "different-credential" || verifiedRuns !== undefined) &&
				(verifiedRuns?.every(({ repository }) =>
					repository.split("/").every((part) => !trackKey.test(part)),
				) ??
					true),
		),
	);

const projectionSchema = z.strictObject({
	version: z.literal(1),
	incidents: boundedArray(incidentSchema, 0, 20).refine((incidents) =>
		unique(incidents.map(({ issue }) => issue)),
	),
});

export type CredentialImpactIncident = z.infer<typeof incidentSchema>;
export type CredentialImpactSourceIncident = z.infer<typeof sourceIncidentSchema>;

const sourceProjectionSchema = z.strictObject({
	version: z.literal(2),
	incidents: boundedArray(sourceIncidentSchema, 0, 20).refine(
		(incidents) =>
			unique(incidents.map(({ incidentId }) => incidentId)) &&
			unique(incidents.map(({ observationId }) => observationId)),
	),
});

function parseProjection<Projection>(value: unknown, schema: z.ZodType<Projection>): Projection {
	try {
		const result = schema.safeParse(value);
		if (result.success) return result.data;
	} catch {
		// An unknown value can throw during property access. Discard that error too.
	}
	throw new Error("Invalid credential impact projection");
}

export function parseCredentialImpactProjection(value: unknown) {
	return parseProjection(value, projectionSchema);
}

export function parseCredentialImpactSourceProjection(value: unknown) {
	return parseProjection(value, sourceProjectionSchema);
}
