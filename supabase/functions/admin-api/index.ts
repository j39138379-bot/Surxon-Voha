const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-admin-session",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

const response = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });

const requiredEnv = (name: string) => {
  const value = Deno.env.get(name);
  if (!value) throw new Error(`Missing server configuration: ${name}`);
  return value;
};

const sha256 = async (value: string) => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(bytes)].map(byte => byte.toString(16).padStart(2, "0")).join("");
};

Deno.serve(async request => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return response({ error: "Method not allowed." }, 405);

  try {
    const url = requiredEnv("SUPABASE_URL");
    const serviceKey = requiredEnv("SUPABASE_SERVICE_ROLE_KEY");
    const restHeaders = {
      apikey: serviceKey,
      Authorization: `Bearer ${serviceKey}`,
      "Content-Type": "application/json",
      Prefer: "return=representation"
    };
    const rest = async (path: string, init: RequestInit = {}) => {
      const result = await fetch(`${url}/rest/v1/${path}`, {
        ...init,
        headers: { ...restHeaders, ...init.headers }
      });
      if (!result.ok) throw new Error(`Database request failed (${result.status}).`);
      return result.status === 204 ? null : result.json();
    };
    const count = async (path: string) => {
      const result = await fetch(`${url}/rest/v1/${path}?select=id`, {
        method: "HEAD",
        headers: { ...restHeaders, Prefer: "count=exact" }
      });
      if (!result.ok) throw new Error(`Database count failed (${result.status}).`);
      const total = result.headers.get("content-range")?.split("/").at(-1);
      return total && total !== "*" ? Number(total) : 0;
    };

    const body = await request.json();
    if (body.action === "public-settings") {
      const settings = await rest("platform_settings?select=key,value");
      return response({ settings });
    }

    if (body.action === "public-user-status") {
      const personalId = String(body.personalId || "");
      if (!/^[0-9]{6}$/.test(personalId)) return response({ error: "Invalid personal ID." }, 400);
      const profiles = await rest(`profiles?select=is_blocked&personal_id=eq.${personalId}&limit=1`);
      return response({ blocked: Boolean(profiles?.[0]?.is_blocked) });
    }

    if (body.action === "login") {
      const email = String(body.email || "").trim().toLowerCase();
      const pin = String(body.pin || "");
      const verified = await fetch(`${url}/rest/v1/rpc/verify_admin_login`, {
        method: "POST",
        headers: {
          ...restHeaders,
          "x-forwarded-for": request.headers.get("x-forwarded-for") || "unknown"
        },
        body: JSON.stringify({ p_email: email, p_pin: pin })
      });
      if (!verified.ok) throw new Error(`Admin verification failed (${verified.status}).`);
      if (!(await verified.json())) return response({ error: "Email or PIN is incorrect." }, 401);

      const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
      const token = [...tokenBytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
      await rest("admin_sessions", {
        method: "POST",
        body: JSON.stringify({
          token_hash: await sha256(token),
          expires_at: new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString()
        })
      });
      return response({ session: token });
    }

    const token = request.headers.get("x-admin-session") || "";
    if (!token) return response({ error: "Admin sign-in required." }, 401);
    const session = await rest(`admin_sessions?select=id&token_hash=eq.${await sha256(token)}&expires_at=gt.${encodeURIComponent(new Date().toISOString())}&limit=1`);
    if (!session?.length) return response({ error: "Admin session expired. Sign in again." }, 401);

    switch (body.action) {
      case "dashboard": {
        const [users, shops, autoServices, bookings, halls, settings] = await Promise.all([
          count("profiles"),
          count("listings?kind=eq.shop&status=eq.active"),
          count("listings?kind=eq.auto_service&status=eq.active"),
          count("wedding_bookings"),
          count("listings?kind=eq.wedding_hall&status=eq.active"),
          rest("platform_settings?select=key,value")
        ]);
        return response({
          counts: { users, shops, autoServices, bookings, halls },
          settings
        });
      }
      case "listings": {
        const listings = await rest("listings?select=id,kind,title,owner,district,verified,status,created_at&order=created_at.desc");
        return response({ listings });
      }
      case "listing-update": {
        const { id, verified } = body;
        if (typeof id !== "string" || typeof verified !== "boolean") return response({ error: "Invalid listing update." }, 400);
        const existing = await rest(`listings?select=id,kind&id=eq.${encodeURIComponent(id)}&limit=1`);
        if (!existing?.length) return response({ error: "Listing not found." }, 404);
        if (!["shop", "auto_service"].includes(existing[0].kind)) {
          return response({ error: "Verification is only available for shops and drivers." }, 400);
        }
        const rows = await rest(`listings?id=eq.${encodeURIComponent(id)}`, {
          method: "PATCH",
          body: JSON.stringify({ verified })
        });
        return response({ listing: rows?.[0] || null });
      }
      case "listing-status": {
        const { id, status } = body;
        if (typeof id !== "string" || !["active", "removed"].includes(status)) {
          return response({ error: "Invalid listing status." }, 400);
        }
        const rows = await rest(`listings?id=eq.${encodeURIComponent(id)}`, {
          method: "PATCH",
          body: JSON.stringify({ status })
        });
        if (!rows?.length) return response({ error: "Listing not found." }, 404);
        return response({ listing: rows[0] });
      }
      case "listing-delete": {
        const id = String(body.id || "");
        if (!id) return response({ error: "Listing ID is required." }, 400);
        const existing = await rest(`listings?select=id&id=eq.${encodeURIComponent(id)}&limit=1`);
        if (!existing?.length) return response({ error: "Listing not found." }, 404);
        await rest(`listings?id=eq.${encodeURIComponent(id)}`, { method: "DELETE", headers: { Prefer: "return=minimal" } });
        return response({ ok: true });
      }
      case "user-lookup": {
        const personalId = String(body.personalId || "");
        if (!/^[0-9]{6}$/.test(personalId)) return response({ error: "Personal ID must contain six digits." }, 400);
        const users = await rest(`profiles?select=id,personal_id,name,email,wallet_balance,bonus_coins&personal_id=eq.${personalId}&limit=1`);
        return response({ user: users?.[0] || null });
      }
      case "user-adjust": {
        const { personalId, field, amount } = body;
        if (!/^[0-9]{6}$/.test(String(personalId)) || !["wallet_balance", "bonus_coins"].includes(field) ||
            !Number.isSafeInteger(amount) || amount === 0) {
          return response({ error: "Invalid balance adjustment." }, 400);
        }
        const current = await rest(`profiles?select=id,${field}&personal_id=eq.${personalId}&limit=1`);
        if (!current?.length) return response({ error: "User not found." }, 404);
        const updated = await rest("rpc/admin_adjust_balance", {
          method: "POST",
          body: JSON.stringify({ p_personal_id: personalId, p_field: field, p_amount: amount })
        });
        if (!updated?.length) return response({ error: "Balance cannot be negative." }, 400);
        return response({ user: updated?.[0] || null });
      }
      case "settings-update": {
        const { key, value } = body;
        if (!["taxi_status", "announcement"].includes(key) ||
            (key === "taxi_status" && !["active", "maintenance"].includes(value)) ||
            (key === "announcement" && (typeof value !== "string" || value.length > 240))) {
          return response({ error: "Invalid setting." }, 400);
        }
        const rows = await rest("platform_settings?on_conflict=key", {
          method: "POST",
          headers: { Prefer: "resolution=merge-duplicates,return=representation" },
          body: JSON.stringify({ key, value, updated_at: new Date().toISOString() })
        });
        return response({ setting: rows?.[0] || null });
      }
      case "logout":
        await rest(`admin_sessions?token_hash=eq.${await sha256(token)}`, { method: "DELETE", headers: { Prefer: "return=minimal" } });
        return response({ ok: true });
      default:
        return response({ error: "Unknown action." }, 400);
    }
  } catch (error) {
    console.error("Admin API request failed:", error);
    return response({ error: error instanceof Error ? error.message : "Server error." }, 500);
  }
});
