# SV ADMIN backend setup

The admin app calls Supabase PostgREST RPCs directly. A successful login creates a random, eight-hour admin session; each read or write RPC validates its hash in the database. The browser only contains the publishable key, never the admin PIN or service-role key.

1. Create a Supabase project and run `supabase/schema.sql` in its SQL editor. `supabase-schema.sql` at the repository root is kept as a matching copy.
2. In **Database → Vault**, create a secret named `sv_admin_pin` and set its value to the owner's PIN. `verify_admin_login` reads it server-side and rate-limits attempts using the request's forwarded IP.
3. Set `SUPABASE_URL` in `admin.html` to the project's **Project URL** and `SUPABASE_ANON_KEY` to its publishable key, then deploy the static site over HTTPS. Never put a service-role key or PIN in the page.
4. The main `index.html` fetches public module settings and blocked-account status from the Edge Function; deploy `admin-api` for those features. Its owner-only Sentinel controls use the same PIN-backed, server-validated admin sessions as `admin.html`.
5. Visit `admin.html`, sign in with the owner's email and PIN, then install **SV ADMIN** from the browser's install menu. The separate `admin-manifest.json` gives it its own app identity.

## Current data integration boundary

The existing `index.html` still stores accounts and listings in each visitor's browser `localStorage`. Sentinel lists shared Supabase profiles plus accounts in the owner's current browser; it cannot enumerate browser-local accounts from other devices until account registration is migrated and old records are imported. Premium/block actions update shared profiles when present and also update a matching account in the owner's browser. Global module switches are stored in Supabase and picked up by app clients during their settings refresh. The existing admin dashboard's counts and listing moderation remain limited to shared Supabase data.
