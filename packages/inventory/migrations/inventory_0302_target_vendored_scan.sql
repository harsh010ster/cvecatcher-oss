-- WP-73 follow-up: vendored C/C++ detection reads source trees and needs a full checkout, so it is opt-in per target.
ALTER TABLE targets ADD COLUMN vendored_scan BOOLEAN NOT NULL DEFAULT false;
