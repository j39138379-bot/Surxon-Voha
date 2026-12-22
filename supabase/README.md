# SV ADMIN backend setup

The admin app calls Supabase PostgREST RPCs directly. A successful login creates a random, eight-hour admin session; each read or write RPC validates its hash in the database. The browser only contains the publishable key, never the admin PIN or service-role key.

1. Create a Supabase project and run `supabase/schema.sql` in its SQL editor. `supabase-schema.sql` at the repository root is kept as a matching copy.
2. In **Database → Vault**, create a secret named `sv_admin_pin` and set its value to the owner's PIN. `verify_admin_login` reads it server-side and rate-limits attempts using the request's forwarded IP.
3. Set `SUPABASE_URL` in `admin.html` to the project's **Project URL** and `SUPABASE_ANON_KEY` to its publishable key, then deploy the static site over HTTPS. Never put a service-role key or PIN in the page.
4. The main `index.html` still fetches public settings from the Edge Function; deploy `admin-api` if that feature is used. `admin.html` no longer depends on the function.
5. Visit `admin.html`, sign in with the owner's email and PIN, then install **SV ADMIN** from the browser's install menu. The separate `admin-manifest.json` gives it its own app identity.

## Current data integration boundary

The existing `index.html` still stores accounts and listings in each visitor's browser `localStorage`. The admin app reads the shared Supabase tables defined in `supabase-schema.sql`; therefore its counts and moderation list will not include those existing browser-local records until the site's account and listing flows are migrated to Supabase and the old records are imported. The global banner and taxi status are already read from the shared settings table. Do not treat the dashboard as a production-wide user/listing console until that data migration is complete.
