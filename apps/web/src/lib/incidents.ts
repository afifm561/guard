import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

export type { IncidentView } from "./incident-schemas";

/** The credential incident projections of the workspace with this slug, or null outside it. */
export const getIncidents = createServerFn({ method: "GET" })
	.validator(z.string().min(1))
	.handler(async ({ data: slug }) => {
		const { listIncidents } = await import("#/server/incidents/gateway");
		return listIncidents(slug);
	});
