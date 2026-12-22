# SV ADMIN backend setup

The admin app uses Supabase Edge Functions; the service-role key and admin PIN must stay server-side.

1. Create a Supabase project and run `supabase-schema.sql` in its SQL editor. The copy at `supabase/schema.sql` contains the same schema.
2. In **Database → Vault**, create a secret named `sv_admin_pin` and set its value to the owner's PIN. The `verify_admin_login` RPC reads it only on the server. Supabase supplies `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` to Edge Functions. Never put the service-role key or PIN in source code or `supabase-config.js`.
3. Deploy the function from the repository root:

   ```sh
   supabase functions deploy admin-api --no-verify-jwt
   ```

   The function validates its own short-lived admin session. Its unauthenticated `public-settings` action only returns the public announcement and taxi status.
4. Put the project's **Project URL** and **anon/public key** in `supabase-config.js`, then deploy the static site over HTTPS. The anon key is intended for browser use; do not use a service-role key here.
5. Visit `admin.html`, sign in with the owner's email and PIN, then install **SV ADMIN** from the browser's install menu. The separate `admin-manifest.json` gives it its own app identity.

## Current data integration boundary

The existing `index.html` still stores accounts and listings in each visitor's browser `localStorage`. The admin app reads the shared Supabase tables defined in `supabase-schema.sql`; therefore its counts and moderation list will not include those existing browser-local records until the site's account and listing flows are migrated to Supabase and the old records are imported. The global banner and taxi status are already read from the shared settings table. Do not treat the dashboard as a production-wide user/listing console until that data migration is complete.
