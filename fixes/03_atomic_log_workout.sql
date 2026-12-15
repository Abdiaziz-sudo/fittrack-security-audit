-- F-07: save a workout + exercises + sets in ONE transaction.
-- SECURITY INVOKER = runs as the calling user, so RLS still applies.
--
-- Call from the app:
--   const { data: id, error } = await supabase.rpc("log_workout", {
--     p_type: type,
--     p_custom_name: type === "Custom" ? customName.trim() : null,
--     p_date: date,
--     p_notes: notes.trim() || null,
--     p_exercises: named.map(e => ({
--       name: e.name.trim(),
--       sets: e.sets.map(s => ({ reps: Number(s.reps), weight_kg: Number(s.weight || 0) }))
--     }))
--   });

CREATE OR REPLACE FUNCTION public.log_workout(
  p_type text,
  p_custom_name text,
  p_date date,
  p_notes text,
  p_exercises jsonb
) RETURNS uuid
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public
AS $$
DECLARE
  v_workout_id uuid;
  v_ex_id uuid;
  v_ex jsonb;
  v_set jsonb;
  v_i int := 0;
  v_j int;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'not authenticated';
  END IF;
  IF jsonb_typeof(p_exercises) <> 'array'
     OR jsonb_array_length(p_exercises) = 0
     OR jsonb_array_length(p_exercises) > 30 THEN
    RAISE EXCEPTION 'workout needs 1 to 30 exercises';
  END IF;

  INSERT INTO workouts (type, custom_name, date, notes)
  VALUES (p_type, p_custom_name, p_date, p_notes)
  RETURNING id INTO v_workout_id;

  FOR v_ex IN SELECT * FROM jsonb_array_elements(p_exercises) LOOP
    IF jsonb_array_length(v_ex->'sets') NOT BETWEEN 1 AND 50 THEN
      RAISE EXCEPTION 'each exercise needs 1 to 50 sets';
    END IF;

    INSERT INTO workout_exercises (workout_id, exercise_name, order_index)
    VALUES (v_workout_id, v_ex->>'name', v_i)
    RETURNING id INTO v_ex_id;

    v_j := 1;
    FOR v_set IN SELECT * FROM jsonb_array_elements(v_ex->'sets') LOOP
      INSERT INTO exercise_sets (workout_exercise_id, set_number, reps, weight_kg)
      VALUES (v_ex_id, v_j, (v_set->>'reps')::int, COALESCE((v_set->>'weight_kg')::numeric, 0));
      v_j := v_j + 1;
    END LOOP;

    v_i := v_i + 1;
  END LOOP;

  RETURN v_workout_id;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.log_workout(text, text, date, text, jsonb) FROM public, anon;
GRANT  EXECUTE ON FUNCTION public.log_workout(text, text, date, text, jsonb) TO authenticated;
