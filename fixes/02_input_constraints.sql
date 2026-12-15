-- F-04 + F-05: enforce limits in the database, not just the UI.
-- Limits match the front-end maxLength values where they exist.
-- NOT VALID = applies to new/updated rows without failing on old data.
-- Run VALIDATE CONSTRAINT later after cleaning old rows.

-- Text lengths (F-04)
ALTER TABLE public.profiles
  ADD CONSTRAINT profiles_display_name_len CHECK (char_length(display_name) <= 50) NOT VALID;

ALTER TABLE public.workouts
  ADD CONSTRAINT workouts_custom_name_len CHECK (custom_name IS NULL OR char_length(custom_name) <= 60) NOT VALID,
  ADD CONSTRAINT workouts_notes_len       CHECK (notes IS NULL OR char_length(notes) <= 1000) NOT VALID;

ALTER TABLE public.workout_exercises
  ADD CONSTRAINT we_exercise_name_len CHECK (char_length(exercise_name) BETWEEN 1 AND 100) NOT VALID;

ALTER TABLE public.goals
  ADD CONSTRAINT goals_title_len         CHECK (char_length(title) BETWEEN 1 AND 100) NOT VALID,
  ADD CONSTRAINT goals_exercise_name_len CHECK (exercise_name IS NULL OR char_length(exercise_name) <= 100) NOT VALID,
  ADD CONSTRAINT goals_unit_len          CHECK (char_length(unit) <= 10) NOT VALID;

-- Number bounds (F-05)
ALTER TABLE public.exercise_sets
  ADD CONSTRAINT sets_reps_max      CHECK (reps <= 1000) NOT VALID,
  ADD CONSTRAINT sets_weight_max    CHECK (weight_kg <= 1000) NOT VALID,
  ADD CONSTRAINT sets_set_number_ok CHECK (set_number BETWEEN 1 AND 100) NOT VALID;

ALTER TABLE public.body_measurements
  ADD CONSTRAINT bm_weight CHECK (weight_kg IS NULL OR weight_kg BETWEEN 0 AND 500) NOT VALID,
  ADD CONSTRAINT bm_chest  CHECK (chest_cm  IS NULL OR chest_cm  BETWEEN 0 AND 300) NOT VALID,
  ADD CONSTRAINT bm_arms   CHECK (arms_cm   IS NULL OR arms_cm   BETWEEN 0 AND 150) NOT VALID,
  ADD CONSTRAINT bm_waist  CHECK (waist_cm  IS NULL OR waist_cm  BETWEEN 0 AND 300) NOT VALID;

ALTER TABLE public.goals
  ADD CONSTRAINT goals_values_ok CHECK (
    target_value BETWEEN 0 AND 100000
    AND (start_value   IS NULL OR start_value   BETWEEN 0 AND 100000)
    AND (current_value IS NULL OR current_value BETWEEN 0 AND 100000)
  ) NOT VALID;

-- Limit the number of rows per workout (stops nested-row flooding)
-- is best done in the RPC in 03_atomic_log_workout.sql.
