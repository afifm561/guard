import { createFileRoute } from "@tanstack/react-router";

export const Route = createFileRoute("/api/incidents/$workspace")({
	server: {
		handlers: {
			GET: async ({ params }) => {
				const { readIncidents } = await import("#/server/incidents/gateway");
				return readIncidents(params.workspace);
			},
		},
	},
});
