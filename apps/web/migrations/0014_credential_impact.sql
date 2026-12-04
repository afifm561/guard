CREATE TABLE `credential_impact_delivery` (
	`organization_id` text NOT NULL,
	`issue_key` text NOT NULL,
	`revision` integer NOT NULL,
	`recipient_user_id` text NOT NULL,
	`state` text NOT NULL,
	`claimed_at` integer NOT NULL,
	`settled_at` integer,
	PRIMARY KEY(`organization_id`, `issue_key`, `revision`, `recipient_user_id`),
	FOREIGN KEY (`organization_id`,`issue_key`,`revision`) REFERENCES `credential_impact_revision`(`organization_id`,`issue_key`,`revision`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "credential_impact_delivery_state" CHECK("credential_impact_delivery"."state" IN ('claimed', 'accepted', 'failed', 'ambiguous'))
);
--> statement-breakpoint
CREATE TABLE `credential_impact_feed` (
	`connection_id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`binding_id` text NOT NULL,
	`enabled_at` integer NOT NULL,
	`next_scan_at` integer NOT NULL,
	`scan_started_at` integer,
	FOREIGN KEY (`connection_id`) REFERENCES `connection`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`organization_id`) REFERENCES `organization`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `credential_impact_feed_org_unique` ON `credential_impact_feed` (`organization_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `credential_impact_feed_binding_unique` ON `credential_impact_feed` (`binding_id`);--> statement-breakpoint
CREATE INDEX `credential_impact_feed_next_scan_idx` ON `credential_impact_feed` (`next_scan_at`);--> statement-breakpoint
CREATE TABLE `credential_impact_revision` (
	`organization_id` text NOT NULL,
	`issue_key` text NOT NULL,
	`revision` integer NOT NULL,
	`connection_id` text NOT NULL,
	`source_commit` text NOT NULL,
	`material_hash` text NOT NULL,
	`report_json` text NOT NULL,
	`accepted_at` integer NOT NULL,
	`notice_state` text NOT NULL,
	PRIMARY KEY(`organization_id`, `issue_key`, `revision`),
	FOREIGN KEY (`organization_id`) REFERENCES `organization`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "credential_impact_revision_number" CHECK("credential_impact_revision"."revision" BETWEEN 1 AND 9007199254740991),
	CONSTRAINT "credential_impact_revision_notice_state" CHECK("credential_impact_revision"."notice_state" IN ('pending', 'quiet', 'settled'))
);
--> statement-breakpoint
-- Nothing references finding, so the copy and replacement work with foreign keys enforced.
CREATE TABLE `__new_finding` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`connection_id` text NOT NULL,
	`fingerprint` text NOT NULL,
	`source` text NOT NULL,
	`severity` text NOT NULL,
	`kind` text NOT NULL,
	`subject` text NOT NULL,
	`title` text NOT NULL,
	`url` text NOT NULL,
	`fixed_version` text,
	`remediation` text,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`raised_at` integer DEFAULT 0 NOT NULL,
	`notified_at` integer,
	`resolved_at` integer,
	`dismissed_at` integer,
	`dismissed_by` text,
	`dismiss_reason` text,
	`track_state` text,
	`track_issue_key` text,
	`track_issue_url` text,
	`source_state` text,
	`source_severity` text,
	`source_rejected` text,
	`source_unconfirmed` integer DEFAULT 0 NOT NULL,
	`source_attempt_at` integer,
	`source_changed_at` integer,
	`track_filed_at` integer,
	`track_filed_by` text,
	`fix_requested_at` integer,
	FOREIGN KEY (`organization_id`) REFERENCES `organization`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`connection_id`) REFERENCES `connection`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "finding_source" CHECK("__new_finding"."source" IN ('cloudflare', 'dependency', 'credential-incident')),
	CONSTRAINT "finding_severity" CHECK("__new_finding"."severity" IN ('critical', 'high', 'moderate', 'low', 'unknown')),
	CONSTRAINT "finding_dismiss_reason" CHECK("__new_finding"."dismiss_reason" IS NULL OR length("__new_finding"."dismiss_reason") <= 200)
);
--> statement-breakpoint
INSERT INTO `__new_finding`("id", "organization_id", "connection_id", "fingerprint", "source", "severity", "kind", "subject", "title", "url", "fixed_version", "remediation", "first_seen_at", "last_seen_at", "raised_at", "notified_at", "resolved_at", "dismissed_at", "dismissed_by", "dismiss_reason", "track_state", "track_issue_key", "track_issue_url", "source_state", "source_severity", "source_rejected", "source_unconfirmed", "source_attempt_at", "source_changed_at", "track_filed_at", "track_filed_by", "fix_requested_at") SELECT "id", "organization_id", "connection_id", "fingerprint", "source", "severity", "kind", "subject", "title", "url", "fixed_version", "remediation", "first_seen_at", "last_seen_at", "raised_at", "notified_at", "resolved_at", "dismissed_at", "dismissed_by", "dismiss_reason", "track_state", "track_issue_key", "track_issue_url", "source_state", "source_severity", "source_rejected", "source_unconfirmed", "source_attempt_at", "source_changed_at", "track_filed_at", "track_filed_by", "fix_requested_at" FROM `finding`;--> statement-breakpoint
DROP TABLE `finding`;--> statement-breakpoint
ALTER TABLE `__new_finding` RENAME TO `finding`;--> statement-breakpoint
CREATE UNIQUE INDEX `finding_fingerprint_unique` ON `finding` (`organization_id`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `finding_connection_idx` ON `finding` (`connection_id`);--> statement-breakpoint
CREATE INDEX `finding_open_idx` ON `finding` (`organization_id`,`resolved_at`);
