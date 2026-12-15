# FitTrack Security Audit

A security review of **FitTrack**, a gym and fitness tracker web app I built (React + TanStack Start front end, Supabase Postgres + Auth back end).

I'm training to be a SOC analyst, so I audited my own app the way an attacker or a reviewer would. I looked at the database rules, the login flow, what the browser can reach, and what a malicious logged-in user could do with the public API.

> **Scope:** source code review (white box) of the FitTrack repo, Dec 2026.
> No live pentesting was done against production. Project IDs and keys are redacted.

---

## TL;DR

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| F-01 | Weak password policy, no MFA | 🟠 Medium | Open |
| F-02 | No security headers set in code (clickjacking, no CSP) | 🟠 Medium | Open |
| F-03 | Child rows can point at another user's workout (RLS doesn't check parent) | 🟡 Low | Fix ready |
| F-04 | No server-side length limits on text fields | 🟡 Low | Fix ready |
| F-05 | No upper bounds on numbers; negative body measurements allowed | 🟡 Low | Fix ready |
| F-06 | Signup errors can reveal which emails are registered | 🟡 Low | Open |
| F-07 | Workout save isn't atomic (partial records on failure) | 🔵 Info | Fix ready |
| F-08 | `.env` committed and not in `.gitignore` | 🔵 Info | Open |
| F-09 | Google Fonts loaded from a third party (user IPs sent to Google) | 🔵 Info | Open |

**Overall: solid baseline.** Row Level Security is on for every table and each user can only read their own data. No critical or high issues were found. The main gaps are account hardening (passwords, MFA, headers) and data validation that only happens in the browser.

📄 Full write-up: [`REPORT.md`](REPORT.md)
🛠️ Fixes: [`fixes/`](fixes/)

---

## What's done well ✅

- **RLS on all 6 tables**, with `user_id = auth.uid()` on both `USING` and `WITH CHECK`, so users can't read or write each other's data.
- **`anon` role has no table grants**. Logged-out visitors can't query anything.
- **Signup trigger is safe**: it's a `SECURITY DEFINER` function with a pinned `search_path` and `EXECUTE` revoked from public/anon/authenticated.
- **Service-role key stays server side** and isn't used anywhere in the app code.
- **No XSS sinks on user data**. React escapes everything, and the only `dangerouslySetInnerHTML` is shadcn's chart CSS built from static config.
- **Cron endpoint auth** uses SHA-256 + `timingSafeEqual`, so it's not open to timing attacks.
- **Server auth middleware** verifies the JWT with `getClaims()` instead of trusting it blindly.

## Methodology

1. Mapped the attack surface: routes, auth flow, Supabase client usage, env files.
2. Reviewed the DB schema, grants and RLS policies in `drizzle/migrations/`.
3. Thought like a **malicious authenticated user** who skips the UI and calls the Supabase REST API directly with their own JWT. Client-side checks don't count as controls.
4. Checked secrets handling, headers, third-party requests, error messages.
5. Rated each finding by likelihood × impact (Critical / High / Medium / Low / Info), loosely following OWASP risk rating.
6. Wrote fixes for each one in [`fixes/`](fixes/).

## OWASP Top 10 (2021) mapping

| OWASP | Finding |
|-------|---------|
| A01 Broken Access Control | F-03 |
| A04 Insecure Design | F-04, F-05, F-07 |
| A05 Security Misconfiguration | F-02, F-08 |
| A07 Identification & Authentication Failures | F-01, F-06 |

## Repo layout

```
README.md            ← you are here
REPORT.md            ← full findings, evidence, attack scenarios, fixes
fixes/
  01_rls_parent_ownership.sql
  02_input_constraints.sql
  03_atomic_log_workout.sql
  vercel.json        ← security headers
```

## Author

**Abdiaziz (Zizu)**, aspiring SOC analyst, Nairobi 🇰🇪
Practicing on TryHackMe and LetsDefend, studying for CompTIA Security+.
