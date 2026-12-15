-- F-03: child rows must belong to a parent the user owns.
-- Run in Supabase SQL editor (or as a new migration).

DROP POLICY IF EXISTS "own exercises" ON public.workout_exercises;
CREATE POLICY "own exercises" ON public.workout_exercises
  FOR ALL TO authenticated
  USING (user_id = (select auth.uid()))
  WITH CHECK (
    user_id = (select auth.uid())
    AND EXISTS (
      SELECT 1 FROM public.workouts w
      WHERE w.id = workout_id
        AND w.user_id = (select auth.uid())
    )
  );

DROP POLICY IF EXISTS "own sets" ON public.exercise_sets;
CREATE POLICY "own sets" ON public.exercise_sets
  FOR ALL TO authenticated
  USING (user_id = (select auth.uid()))
  WITH CHECK (
    user_id = (select auth.uid())
    AND EXISTS (
      SELECT 1 FROM public.workout_exercises we
      WHERE we.id = workout_exercise_id
        AND we.user_id = (select auth.uid())
    )
  );

-- Optional cleanup: find any existing cross-owner rows.
-- SELECT we.* FROM public.workout_exercises we
--   JOIN public.workouts w ON w.id = we.workout_id
--  WHERE we.user_id <> w.user_id;
-- SELECT s.* FROM public.exercise_sets s
--   JOIN public.workout_exercises we ON we.id = s.workout_exercise_id
--  WHERE s.user_id <> we.user_id;
