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

const incidentSchema = z
	.strictObject({
		issue: z.string().regex(/^SEC-[1-9][0-9]{0,5}$/),
		revision: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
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
	})
	.refine(({ observedAt, impact }) => {
		const observedTime = Date.parse(observedAt);
		return impact.every(
			({ verifiedRuns }) =>
				verifiedRuns?.every(({ from, to }) => {
					const end = Date.parse(to);
					return Date.parse(from) <= end && end <= observedTime;
				}) ?? true,
		);
	});

const projectionSchema = z.strictObject({
	version: z.literal(1),
	incidents: boundedArray(incidentSchema, 0, 20).refine((incidents) =>
		unique(incidents.map(({ issue }) => issue)),
	),
});

export type CredentialImpactIncident = z.infer<typeof incidentSchema>;

export function parseCredentialImpactProjection(value: unknown): z.infer<typeof projectionSchema> {
	try {
		const result = projectionSchema.safeParse(value);
		if (result.success) return result.data;
	} catch {
		// An unknown value can throw during property access. Discard that error too.
	}
	throw new Error("Invalid credential impact projection");
}
