ALTER TABLE `credential_impact_revision` ADD `source_incident_id` text;--> statement-breakpoint
ALTER TABLE `credential_impact_revision` ADD `source_revision` integer;--> statement-breakpoint
CREATE INDEX `credential_impact_source_incident_idx` ON `credential_impact_revision` (`organization_id`,`source_incident_id`) WHERE "credential_impact_revision"."source_incident_id" IS NOT NULL;