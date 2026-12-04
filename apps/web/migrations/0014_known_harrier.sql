CREATE TABLE `ops_incident` (
	`organization_id` text NOT NULL,
	`incident_id` text NOT NULL,
	`connection_id` text NOT NULL,
	`version` text NOT NULL,
	`severity` text NOT NULL,
	`state` text NOT NULL,
	`happened` text NOT NULL,
	`affected_services` text NOT NULL,
	`different_credentials` text NOT NULL,
	`unresolved_exposure` text,
	`next_action` text NOT NULL,
	`observed_at` integer NOT NULL,
	`evidence` text NOT NULL,
	`track_issue` text NOT NULL,
	`material` text NOT NULL,
	`version_conflict_at` integer,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	PRIMARY KEY(`organization_id`, `incident_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organization`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`connection_id`) REFERENCES `connection`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ops_incident_severity" CHECK("ops_incident"."severity" IN ('critical', 'high', 'moderate', 'low', 'unknown')),
	CONSTRAINT "ops_incident_state" CHECK("ops_incident"."state" IN ('confirmed', 'contained', 'resolved'))
);
--> statement-breakpoint
CREATE INDEX `ops_incident_connection_idx` ON `ops_incident` (`connection_id`);--> statement-breakpoint
CREATE TABLE `ops_incident_delivery` (
	`organization_id` text NOT NULL,
	`incident_id` text NOT NULL,
	`version` text NOT NULL,
	`outcome` text NOT NULL,
	`recipients` integer DEFAULT 0 NOT NULL,
	`accepted` integer DEFAULT 0 NOT NULL,
	`failed` integer DEFAULT 0 NOT NULL,
	`claimed_at` integer NOT NULL,
	`finished_at` integer,
	PRIMARY KEY(`organization_id`, `incident_id`, `version`),
	FOREIGN KEY (`organization_id`) REFERENCES `organization`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`organization_id`,`incident_id`) REFERENCES `ops_incident`(`organization_id`,`incident_id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ops_incident_delivery_outcome" CHECK("ops_incident_delivery"."outcome" IN ('sending', 'accepted', 'failed', 'ambiguous', 'no_recipients'))
);
