-- Which of the six identicon patterns generated from a person's account id they chose (0-5). Recognition only:
-- clients remember the variant they last saw per person and say so when it changes; safety numbers verify.
ALTER TABLE users ADD COLUMN IF NOT EXISTS pattern_variant SMALLINT NOT NULL DEFAULT 0
    CHECK (pattern_variant BETWEEN 0 AND 5);
