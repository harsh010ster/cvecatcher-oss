-- WP-116: "suggestion" feedback (a feature request or a problem report, one short redacted line).
-- topic is the person's own choice (feature | problem); the text follows the same rules as comments (redacted before
-- insert, <= 280 characters, cleared after 180 days). Insights only ever show keyword and theme counts, never text.

ALTER TABLE product_feedback DROP CONSTRAINT IF EXISTS product_feedback_kind_check;
ALTER TABLE product_feedback ADD CONSTRAINT product_feedback_kind_check
  CHECK (kind IN ('finding-wrong', 'thumbs', 'comment', 'suggestion'));
ALTER TABLE product_feedback ADD COLUMN IF NOT EXISTS topic TEXT CHECK (topic IN ('feature', 'problem'));
-- A suggestion always names its topic (its text may be cleared later by retention, so text is not required here).
ALTER TABLE product_feedback DROP CONSTRAINT IF EXISTS product_feedback_suggestion_topic;
ALTER TABLE product_feedback ADD CONSTRAINT product_feedback_suggestion_topic
  CHECK (kind <> 'suggestion' OR topic IS NOT NULL);
