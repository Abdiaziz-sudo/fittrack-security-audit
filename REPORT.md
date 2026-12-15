# FitTrack Security Audit: Full Report

**Target:** FitTrack (gym/fitness tracker web app)
**Stack:** React 19, TanStack Start/Router, Supabase (Postgres + Auth), Vite
**Type:** White-box source code review
**Date:** December 2026
**Auditor:** Abdiaziz (Zizu)

---

## 1. Threat model

**Assets:** user accounts, workout history, body measurements (weight, chest, arms, waist) and goals. Body data is personal and some people consider it sensitive.

**Attackers considered:**
- **Logged-out visitor.** Can reach the public pages and the Supabase API with the publishable key.
- **Malicious logged-in user.** Has a valid account and JWT, and ignores the UI to call the Supabase REST API (`/rest/v1/...`) directly with curl or Burp. **This is the main threat**, because Supabase apps expose the database to the browser on purpose and RLS is the only thing in the way.
- **Credential attacker.** Credential stuffing or password guessing against `/auth/v1/token`.

**Trust boundary:** everything in the browser (form `maxLength`, `min`, validation in `log.tsx`) can be bypassed. Only Postgres constraints and RLS policies count as real controls.

---

## 2. Findings

### F-01: Weak password policy, no MFA
**Severity:** 🟠 Medium | **OWASP:** A07

**Evidence:** `src/routes/signup.tsx`
```ts
if (password.length < 6) { toast.error("Password must be at least 6 characters."); return; }
```
The minimum is 6 characters, with no complexity rule and no breached-password check. That check only runs in the browser, so the real limit is whatever Supabase Auth is set to, and Supabase's default is also 6. There's no MFA option.

**Attack scenario:** credential stuffing with leaked passwords like `123456` or `qwerty`. Supabase rate-limits auth, but weak passwords plus no MFA means a reused password gives full account access.

**Fix:**
- In Supabase **Auth → Providers → Email**, set the minimum length to **10+** and require letters + digits.
- Turn on **leaked password protection** (HaveIBeenPwned check).
- Offer **TOTP MFA** (`supabase.auth.mfa.enroll`) in Settings.
- Match the front-end check to the server rule so users get a clear message.

---

### F-02: No security headers set in code
**Severity:** 🟠 Medium | **OWASP:** A05

**Evidence:** `src/server.ts` returns responses without setting any security headers, and there's no `vercel.json` or middleware adding them.

Missing:
| Header | Risk if missing |
|---|---|
| `Content-Security-Policy` / `frame-ancestors` | No XSS defense in depth; the login page can be framed (clickjacking) |
| `X-Frame-Options` | Same clickjacking risk on older browsers |
| `Strict-Transport-Security` | First visit can be downgraded to HTTP |
| `Referrer-Policy` | Full URLs leak to third parties |
| `X-Content-Type-Options` | MIME sniffing |
| `Permissions-Policy` | Unneeded browser features stay enabled |

**Attack scenario:** an attacker puts FitTrack in an invisible iframe on their own page and tricks a logged-in user into clicking "Delete workout".

**Note:** the hosting platform may add some of these at the edge. Verify the live site with `curl -I https://<domain>` or securityheaders.com.

**Fix:** [`fixes/vercel.json`](fixes/vercel.json)
- Set `connect-src` to your real Supabase URL.
- TanStack Start SSR can inject inline scripts. Ship the CSP as `Content-Security-Policy-Report-Only` first, check the browser console, then enforce it (add hashes or nonces if needed).

---

### F-03: Child rows don't check the parent's owner
**Severity:** 🟡 Low | **OWASP:** A01 Broken Access Control

**Evidence:** `drizzle/migrations/0000_fittrack_schema.sql`
```sql
CREATE POLICY "own exercises" ON public.workout_exercises FOR ALL TO authenticated
  USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
CREATE POLICY "own sets" ON public.exercise_sets FOR ALL TO authenticated
  USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
```
The policy checks that the **row** belongs to me. It does **not** check that the `workout_id` (or `workout_exercise_id`) I'm attaching to also belongs to me. Postgres foreign key checks bypass RLS, so the insert succeeds.

**Attack scenario:**
```http
POST /rest/v1/workout_exercises
Authorization: Bearer <attacker JWT>
{"workout_id": "<victim's workout UUID>", "exercise_name": "x"}
```
→ `201 Created`. A row owned by the attacker now hangs off the victim's workout.

**Why only Low:**
- The attacker needs the victim's workout UUID, which is random (v4) and never shown to other users.
- The victim's RLS hides the attacker's row, so nothing appears in the victim's app.
- What's left is broken data integrity (the attacker's rows get deleted when the victim deletes the workout, via `ON DELETE CASCADE`).

It's still a **broken access control pattern**, and in a future feature (shared workouts, coaches) it could become a real data leak. Fix it now.

**Fix:** [`fixes/01_rls_parent_ownership.sql`](fixes/01_rls_parent_ownership.sql). `WITH CHECK` also requires the parent to be owned by `auth.uid()`.

---

### F-04: No server-side length limits on text
**Severity:** 🟡 Low | **OWASP:** A04

**Evidence:** the UI sets `maxLength` (display name 50, custom name 60, notes 1000), but the DB columns are plain `text` with no `CHECK`. Unconstrained: `workouts.notes`, `workouts.custom_name`, `profiles.display_name`, `workout_exercises.exercise_name`, `goals.title`, `goals.exercise_name`, `goals.unit`.

**Attack scenario:** a user sends a 5 MB `notes` value straight to the API. Repeated, this inflates storage and egress costs (free tier limits), slows `workoutsQuery` (which loads the full history with every nested row), and can break the UI layout.

**Fix:** [`fixes/02_input_constraints.sql`](fixes/02_input_constraints.sql)

---

### F-05: Numbers not bounded
**Severity:** 🟡 Low | **OWASP:** A04

**Evidence:**
- `exercise_sets.reps` and `weight_kg` have `>= 0` but no maximum, so `weight_kg = 1e30` is accepted.
- `body_measurements.*` have **no checks at all**, so negative weight is accepted.
- `goals.target_value`, `start_value`, `current_value` are unbounded.

**Impact:** junk values break stats, charts and PR calculations (`src/lib/stats.ts`), and huge numerics waste storage. Mostly a self-harm and data quality issue, since users only see their own data.

**Fix:** [`fixes/02_input_constraints.sql`](fixes/02_input_constraints.sql)

---

### F-06: Account enumeration on signup
**Severity:** 🟡 Low | **OWASP:** A07

**Evidence:** `signup.tsx` shows Supabase's raw error with `toast.error(error.message)`. Depending on Supabase settings, a registered email can return "User already registered" while a new one doesn't, which tells an attacker who has an account.

Login is fine. Supabase returns a generic "Invalid login credentials".

**Fix:**
- Keep **email confirmation ON**. Supabase then returns a fake success for existing emails.
- In the UI, map auth errors to one generic message, e.g. *"If that email can be used, we've sent a link."*

---

### F-07: Workout save isn't atomic
**Severity:** 🔵 Info | **OWASP:** A04

**Evidence:** `src/routes/_authenticated/log.tsx` makes **3 separate inserts** (workout → exercises → sets). If request 2 or 3 fails (network drop, constraint error), an empty or half-filled workout stays in the DB.

**Fix:** one Postgres function called with `supabase.rpc()` that does everything in a single transaction. See [`fixes/03_atomic_log_workout.sql`](fixes/03_atomic_log_workout.sql). It runs as `SECURITY INVOKER`, so RLS still applies.

---

### F-08: `.env` committed to the repo
**Severity:** 🔵 Info | **OWASP:** A05

**Evidence:** `.env` is tracked in git, and `.gitignore` has `*.local` but not `.env`.

Right now it only holds the Supabase URL, project ID and **publishable** key. These are designed to be public, since they ship in the JS bundle anyway. **No secret is leaked today.**

The risk is the habit: if someone later adds `SUPABASE_SERVICE_ROLE_KEY` to `.env`, it goes straight into git history. That key **bypasses all RLS** and means full database takeover.

**Fix:**
```gitignore
.env
.env.*
!.env.example
```
Commit a `.env.example` with placeholder values, and put real secrets in Vercel environment variables. Add a secret scanner (GitHub secret scanning or `gitleaks` in CI).

---

### F-09: Third-party font requests
**Severity:** 🔵 Info | **Category:** Privacy

**Evidence:** `__root.tsx` loads Barlow Condensed + Inter from `fonts.googleapis.com`, so every visitor's IP and user agent go to Google. In the EU, courts have ruled this a GDPR issue. In Kenya, the Data Protection Act 2019 means it should at least be disclosed.

**Fix:** self-host the fonts (`@fontsource/inter`, `@fontsource/barlow-condensed`) or mention Google Fonts in the privacy policy. Self-hosting also makes the CSP simpler.

---

## 3. Verification steps

How to confirm the fixes, as a logged-in test user calling the API directly:

```bash
# F-03: should now FAIL with 403/new row violates RLS
curl -X POST "$SUPABASE_URL/rest/v1/workout_exercises" \
  -H "apikey: $PUBLISHABLE_KEY" -H "Authorization: Bearer $USER_A_JWT" \
  -H "Content-Type: application/json" \
  -d '{"workout_id":"<USER_B_WORKOUT_ID>","exercise_name":"test"}'

# F-04: should FAIL with check constraint violation
curl -X POST "$SUPABASE_URL/rest/v1/workouts" \
  -H "apikey: $PUBLISHABLE_KEY" -H "Authorization: Bearer $USER_A_JWT" \
  -H "Content-Type: application/json" \
  -d "{\"type\":\"Push\",\"notes\":\"$(head -c 5000 /dev/zero | tr '\0' 'A')\"}"

# F-02: headers present
curl -sI https://<fittrack-domain> | grep -iE 'content-security|x-frame|strict-transport|referrer'
```

---

## 4. Remediation priority

1. **F-01** Password policy + leaked password protection (5 min in the Supabase dashboard)
2. **F-02** Security headers (`vercel.json`)
3. **F-03** RLS parent ownership (`01_rls_parent_ownership.sql`)
4. **F-04 / F-05** Constraints (`02_input_constraints.sql`)
5. **F-08** `.gitignore` + secret scanning
6. **F-06, F-07, F-09** UX/privacy polish

---

## 5. Lessons learned

- With Supabase, **the database is your API**. If a rule isn't in RLS or a constraint, it doesn't exist.
- RLS on child tables has to check **the parent's ownership**, not just its own `user_id` column.
- Client-side validation is UX, not security.
- Secure defaults (RLS on, no anon grants) did most of the heavy lifting here. Hardening is about closing the gaps around them.
