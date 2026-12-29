// ══════════════════════════════════════════════════════════════════
//  Warehub SaaS — Cloudflare Worker API
//  Auth: Clerk JWT verification via JWKS
//  Data: Cloudflare D1 with tenant isolation
// ══════════════════════════════════════════════════════════════════

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Tenant-ID",
  "Access-Control-Max-Age": "86400",
};

const CLERK_DOMAIN = "clerk.login.wareplatform.com";
const CLERK_JWKS = `https://${CLERK_DOMAIN}/.well-known/jwks.json`;

// ── Helpers ───────────────────────────────────────────────────────

function uuid() {
  return crypto.randomUUID();
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

function err(message, status = 400) {
  return json({ error: message }, status);
}

function b64url(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return atob(str);
}

// ── Clerk JWT Verification ────────────────────────────────────────

let _jwksCache = null;
let _jwksCacheAt = 0;

async function getJwks() {
  if (_jwksCache && Date.now() - _jwksCacheAt < 3600000) return _jwksCache;
  const resp = await fetch(CLERK_JWKS);
  const data = await resp.json();
  _jwksCache = data.keys;
  _jwksCacheAt = Date.now();
  return _jwksCache;
}

async function verifyClerkJWT(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const header = JSON.parse(b64url(parts[0]));
    const payload = JSON.parse(b64url(parts[1]));

    if (payload.exp && Date.now() / 1000 > payload.exp) return null;

    const keys = await getJwks();
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;

    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
    const sig = Uint8Array.from(b64url(parts[2]), (c) => c.charCodeAt(0));

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      sig,
      data
    );
    return valid ? payload : null;
  } catch (e) {
    return null;
  }
}

// ── Auth middleware ───────────────────────────────────────────────

async function resolveAuth(request, env) {
  const authHeader = request.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;

  const token = authHeader.slice(7);
  const payload = await verifyClerkJWT(token);
  if (!payload) return null;

  const clerkUserId = payload.sub;

  const row = await env.DB.prepare(
    `SELECT u.id as userId, u.role, u.name as userName, u.email as userEmail,
            t.id as tenantId, t.name as tenantName, t.plan, t.plan_expires_at,
            t.stripe_customer_id, t.stripe_subscription_id, t.cancel_at_period_end,
            t.trial_started_at
     FROM users u
     JOIN tenants t ON t.id = u.tenant_id
     WHERE u.clerk_user_id = ?`
  )
    .bind(clerkUserId)
    .first();

  if (!row) return null;

  return {
    clerkUserId,
    userId: row.userId,
    userEmail: row.userEmail || "",
    role: row.role,
    tenant: {
      id: row.tenantId,
      name: row.tenantName,
      plan: row.plan,
      plan_expires_at: row.plan_expires_at,
      cancel_at_period_end: !!row.cancel_at_period_end,
      trial_started_at: row.trial_started_at || null,
      stripe_customer_id: row.stripe_customer_id || null,
      stripe_subscription_id: row.stripe_subscription_id || null,
    },
  };
}

function requireOwner(auth) {
  if (auth.role !== "owner") return err("Only the account owner can do this", 403);
  return null;
}

function requirePayroll(auth) {
  if (auth.role !== "owner" && auth.role !== "manager") {
    return err("Payroll is limited to the account owner or a manager", 403);
  }
  return null;
}

const TRIAL_DAYS = 14;

// Single source of truth for "does this tenant currently have access" —
// a paid plan always counts; a trial counts only within its first 14 days.
// Previously this was computed 4 separate times, none of which ever
// counted 'trial' as active at all — meaning the advertised 14-day free
// trial never actually worked.
function tenantIsActive(tenant) {
  if (tenant.plan === "starter" || tenant.plan === "pro" || tenant.plan === "basic") {
    return true;
  }
  if (tenant.plan === "trial" && tenant.trial_started_at) {
    const trialEnd = tenant.trial_started_at + TRIAL_DAYS * 86400;
    return Math.floor(Date.now() / 1000) < trialEnd;
  }
  return false;
}

function trialEndsAt(tenant) {
  if (!tenant.trial_started_at) return null;
  return new Date((tenant.trial_started_at + TRIAL_DAYS * 86400) * 1000).toISOString();
}

// ── API key auth (for third-party integrations, e.g. an ERP) ──────
// Separate from Clerk JWT auth — machine clients authenticate with a
// long-lived key instead of a human session token.

function generateApiKey() {
  const raw = "wh_live_" + Array.from(crypto.getRandomValues(new Uint8Array(24)))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return raw;
}

async function hashApiKey(key) {
  const data = new TextEncoder().encode(key);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Returns { tenant } for a valid, non-revoked API key, or null.
async function resolveApiKeyAuth(request, env) {
  const keyHeader = request.headers.get("X-API-Key") || "";
  if (!keyHeader.startsWith("wh_live_")) return null;

  const hash = await hashApiKey(keyHeader);
  const row = await env.DB.prepare(
    `SELECT ak.id as keyId, ak.tenant_id, t.id as tenantId, t.name as tenantName,
            t.plan, t.plan_expires_at, t.cancel_at_period_end
     FROM api_keys ak
     JOIN tenants t ON t.id = ak.tenant_id
     WHERE ak.key_hash = ? AND ak.revoked = 0`
  )
    .bind(hash)
    .first();

  if (!row) return null;

  // Fire-and-forget last-used timestamp — don't block the request on it.
  env.DB.prepare(`UPDATE api_keys SET last_used_at = unixepoch() WHERE id = ?`)
    .bind(row.keyId)
    .run()
    .catch(() => {});

  return {
    apiKeyId: row.keyId,
    tenant: {
      id: row.tenantId,
      name: row.tenantName,
      plan: row.plan,
      plan_expires_at: row.plan_expires_at,
      cancel_at_period_end: !!row.cancel_at_period_end,
    },
  };
}

// ── Outbound webhooks — fire events to a tenant's registered ERP/
// integration endpoint in real time as things happen in the app.

async function fireWebhookEvent(tenantId, eventType, payload, env) {
  const { results: endpoints } = await env.DB.prepare(
    `SELECT id, url, secret, events FROM webhook_endpoints
     WHERE tenant_id = ? AND active = 1`
  )
    .bind(tenantId)
    .all();

  for (const ep of endpoints) {
    const subscribedEvents = (ep.events || "").split(",").map((s) => s.trim());
    if (!subscribedEvents.includes(eventType) && !subscribedEvents.includes("*")) continue;

    const body = JSON.stringify({ type: eventType, data: payload, timestamp: Date.now() });
    try {
      const sig = await signWebhookBody(body, ep.secret);
      const resp = await fetch(ep.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Warehub-Signature": sig,
        },
        body,
      });
      await env.DB.prepare(
        `UPDATE webhook_endpoints SET last_triggered_at = unixepoch(), last_status = ? WHERE id = ? AND tenant_id = ?`
      )
        .bind(resp.status, ep.id, tenantId)
        .run();
    } catch (e) {
      console.error(`[Warehub Webhook] Failed to deliver to ${ep.url}:`, e.message);
      await env.DB.prepare(
        `UPDATE webhook_endpoints SET last_triggered_at = unixepoch(), last_status = 0 WHERE id = ? AND tenant_id = ?`
      )
        .bind(ep.id, tenantId)
        .run()
        .catch(() => {});
    }
  }
}

async function signWebhookBody(body, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function createApiKey(request, tenant, auth, env) {
  const b = await request.json().catch(() => ({}));
  const name = (b.name || "").trim() || "Unnamed key";

  const rawKey = generateApiKey();
  const hash = await hashApiKey(rawKey);
  const prefix = rawKey.slice(0, 14) + "…"; // e.g. "wh_live_a1b2c3…" for display

  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(id, tenant.id, name, hash, prefix, auth.userId)
    .run();

  // The raw key is only ever shown this one time — it isn't recoverable
  // from storage afterward (only its hash is kept).
  return json({ id, key: rawKey, prefix }, 201);
}

async function createWebhookEndpoint(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const url = (b.url || "").trim();
  const events = Array.isArray(b.events) && b.events.length ? b.events.join(",") : "*";
  if (!url || !url.startsWith("https://")) {
    return err("A valid https:// URL is required");
  }

  const secretBytes = crypto.getRandomValues(new Uint8Array(24));
  const secret = Array.from(secretBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO webhook_endpoints (id, tenant_id, url, secret, events)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(id, tenant.id, url, secret, events)
    .run();

  // Secret is shown once, same pattern as the API key itself — needed so
  // the ERP side can verify the X-Warehub-Signature header on delivery.
  return json({ id, url, secret, events }, 201);
}

// ── Interactive AI chat/actions proxy ────────────────────────────
async function handleAiChat(request, tenant, env) {
  if (!env.ANTHROPIC_KEY) return err("AI is not configured for this deployment.", 503);

  let body;
  try {
    body = await request.json();
  } catch (e) {
    return err("Invalid request body", 400);
  }

  const messages = Array.isArray(body.messages) ? body.messages : null;
  if (!messages || !messages.length) return err("messages is required", 400);

  const maxTokens = Math.min(Number(body.max_tokens) || 2000, 4096);

  const resp = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": env.ANTHROPIC_KEY,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: body.model || "claude-sonnet-5",
      max_tokens: maxTokens,
      system: typeof body.system === "string" ? body.system : undefined,
      tools: Array.isArray(body.tools) ? body.tools : undefined,
      messages,
    }),
  });

  const data = await resp.json();
  if (!resp.ok) {
    console.error("[Warehub AI] Anthropic error:", resp.status, JSON.stringify(data));
    return err(data.error?.message || "AI request failed", resp.status);
  }

  return json(data);
}

// ── Router ────────────────────────────────────────────────────────

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env, ctx);
    } catch (e) {
      console.error("[Warehub] Unhandled error:", e.message, e.stack);
      return new Response(
        JSON.stringify({ error: "Internal server error", detail: e.message }),
        {
          status: 500,
          headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
        }
      );
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runNightlyAnalysis(env));
  },
};

async function handleRequest(request, env, ctx) {
  const url = new URL(request.url);
  const method = request.method;
  const path = url.pathname;

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  // ── Public routes ──────────────────────────────────────────────
  if (method === "POST" && path === "/api/tenants/register") {
    return handleRegister(request, env, ctx);
  }
  if (method === "POST" && path === "/api/billing/webhook") {
    return handleStripeWebhook(request, env);
  }
  if (method === "GET" && path === "/api/billing/plans") {
    return getBillingPlans();
  }

  // ── API key routes (third-party integrations, e.g. an ERP) ──────
  // Separate auth path from the Clerk-session routes below — machine
  // clients present X-API-Key instead of a Bearer JWT.
  if (path.startsWith("/api/v1/")) {
    const apiAuth = await resolveApiKeyAuth(request, env);
    if (!apiAuth) return err("Invalid or missing API key", 401);
    const v1Tenant = apiAuth.tenant;

    if (path === "/api/v1/orders" && method === "GET") {
      return v1GetOrders(request, v1Tenant, env);
    }
    if (path === "/api/v1/orders" && method === "POST") {
      return v1CreateOrders(request, v1Tenant, env);
    }
    const v1OrderMatch = path.match(/^\/api\/v1\/orders\/([^/]+)$/);
    if (v1OrderMatch && method === "PATCH") {
      return v1UpdateOrder(request, v1Tenant, v1OrderMatch[1], env);
    }
    return err("Not found", 404);
  }

  // ── Authenticated routes ───────────────────────────────────────
  const auth = await resolveAuth(request, env);
  if (!auth) return err("Unauthorized", 401);

  const { tenant } = auth;

  // Only block access once the period has passed AND it's not set to
  // auto-renew — an auto-renewing sub's plan_expires_at is just next
  // month's billing date, not a cutoff. If a renewal webhook is late,
  // this avoids locking out a paying customer.
  if (
    tenant.cancel_at_period_end &&
    tenant.plan_expires_at &&
    new Date(tenant.plan_expires_at) < new Date()
  ) {
    return err(
      "Subscription expired — please renew at app.warehub.com/billing",
      402
    );
  }
  // A trial tenant whose 14 days have run out and never subscribed.
  // Billing stays open so they can pay. Everything else stays closed.
  const billingPath =
    path === "/api/billing/status" ||
    path === "/api/billing/checkout" ||
    path === "/api/billing/portal";
  if (tenant.plan === "trial" && !tenantIsActive(tenant) && !billingPath) {
    return err(
      "Your free trial has ended — choose a plan at app.wareplatform.com/billing.html to continue",
      402
    );
  }

  if (path === "/api/health") {
    return json({ status: "ok", tenant: tenant.name, plan: tenant.plan });
  }

  if (path === "/api/ai" && method === "POST") {
    const denied = requireFeature(tenant, "ai");
    if (denied) return denied;
    return handleAiChat(request, tenant, env);
  }

  if (path === "/api/billing/status" && method === "GET") {
    return json({
      plan: tenant.plan || "trial",
      active: tenantIsActive(tenant),
      expiresAt: tenant.plan_expires_at || null,
      cancelAtPeriodEnd: tenant.cancel_at_period_end || false,
      trialEndsAt: tenant.plan === "trial" ? trialEndsAt(tenant) : null,
    });
  }
  if (path === "/api/billing/checkout" && method === "POST") {
    return createCheckoutSession(request, tenant, auth, env);
  }
  if (path === "/api/billing/portal" && method === "POST") {
    return createBillingPortal(request, tenant, env);
  }

  // ── Reconciliation issues (owner only) ──────────────────────────
  if (path === "/api/billing/issues" && method === "GET") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    const { results } = await env.DB.prepare(
      `SELECT id, issue, d1_plan, stripe_status, detected_at
       FROM reconciliation_issues
       WHERE tenant_id = ? AND resolved = 0
       ORDER BY detected_at DESC`
    )
      .bind(tenant.id)
      .all();
    return json({ issues: results });
  }

  // ── Per-tenant ERP connectors (owner only) ──────────────────────
  if (path === "/api/integrations/connectors" && method === "GET") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    try {
      const { results } = await env.DB.prepare(
        `SELECT id, provider, display_name, active, last_sync_at, last_sync_status, created_at, updated_at,
                CASE WHEN credentials_json IS NOT NULL AND credentials_json != '{}' THEN 1 ELSE 0 END as has_credentials
         FROM integrations WHERE tenant_id = ? ORDER BY provider`
      )
        .bind(tenant.id)
        .all();
      return json({ connectors: results || [] });
    } catch (e) {
      // Table missing before migration
      return json({ connectors: [], hint: "Run integrations_migration.sql" });
    }
  }

  if (path === "/api/integrations/connectors" && method === "POST") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    const b = await request.json().catch(() => ({}));
    const provider = String(b.provider || "").trim().toLowerCase();
    if (!provider || !/^[a-z0-9_-]{2,40}$/.test(provider)) {
      return err("provider is required");
    }
    const appKey = String(b.app_key || "").trim();
    const appSecret = String(b.app_secret || "").trim();
    if (!appKey || !appSecret) return err("app_key and app_secret are required");
    if (appKey.length > 200 || appSecret.length > 200) return err("Credentials too long");

    const id = uuid();
    const displayName = String(b.display_name || provider).slice(0, 80);
    const credsJson = JSON.stringify({ app_key: appKey, app_secret: appSecret });
    const configJson = JSON.stringify(b.config || {});

    try {
      // Upsert: one connector per provider per tenant
      const existing = await env.DB.prepare(
        `SELECT id FROM integrations WHERE tenant_id = ? AND provider = ?`
      )
        .bind(tenant.id, provider)
        .first();

      if (existing) {
        await env.DB.prepare(
          `UPDATE integrations
           SET credentials_json = ?, config_json = ?, display_name = ?, active = 1,
               updated_at = datetime('now')
           WHERE id = ? AND tenant_id = ?`
        )
          .bind(credsJson, configJson, displayName, existing.id, tenant.id)
          .run();
        return json({ id: existing.id, provider, updated: true });
      }

      await env.DB.prepare(
        `INSERT INTO integrations (id, tenant_id, provider, display_name, credentials_json, config_json, active)
         VALUES (?, ?, ?, ?, ?, ?, 1)`
      )
        .bind(id, tenant.id, provider, displayName, credsJson, configJson)
        .run();
      return json({ id, provider, created: true }, 201);
    } catch (e) {
      return err("Failed to save connector: " + e.message, 500);
    }
  }

  const connectorMatch = path.match(/^\/api\/integrations\/connectors\/([^/]+)$/);
  if (connectorMatch && method === "DELETE") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    await env.DB.prepare(
      `DELETE FROM integrations WHERE id = ? AND tenant_id = ?`
    )
      .bind(connectorMatch[1], tenant.id)
      .run();
    return json({ ok: true });
  }

  // ── API integrations (owner only) — keys + outbound webhooks ────
  if (path === "/api/integrations/keys" && method === "GET") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    const { results } = await env.DB.prepare(
      `SELECT id, name, key_prefix, created_at, last_used_at, revoked
       FROM api_keys WHERE tenant_id = ? AND revoked = 0 ORDER BY created_at DESC`
    )
      .bind(tenant.id)
      .all();
    return json({ keys: results });
  }
  if (path === "/api/integrations/keys" && method === "POST") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    return createApiKey(request, tenant, auth, env);
  }
  const keyRevokeMatch = path.match(/^\/api\/integrations\/keys\/([^/]+)$/);
  if (keyRevokeMatch && method === "DELETE") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    await env.DB.prepare(
      `UPDATE api_keys SET revoked = 1 WHERE id = ? AND tenant_id = ?`
    )
      .bind(keyRevokeMatch[1], tenant.id)
      .run();
    return json({ ok: true });
  }
  if (path === "/api/integrations/webhooks" && method === "GET") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    const { results } = await env.DB.prepare(
      `SELECT id, url, events, active, created_at, last_triggered_at, last_status
       FROM webhook_endpoints WHERE tenant_id = ? ORDER BY created_at DESC`
    )
      .bind(tenant.id)
      .all();
    return json({ webhooks: results });
  }
  if (path === "/api/integrations/webhooks" && method === "POST") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    return createWebhookEndpoint(request, tenant, env);
  }
  const webhookDeleteMatch = path.match(/^\/api\/integrations\/webhooks\/([^/]+)$/);
  if (webhookDeleteMatch && method === "DELETE") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    await env.DB.prepare(
      `DELETE FROM webhook_endpoints WHERE id = ? AND tenant_id = ?`
    )
      .bind(webhookDeleteMatch[1], tenant.id)
      .run();
    return json({ ok: true });
  }

  // ── Team management (owner only) ───────────────────────────────
  if (path === "/api/team" && method === "GET") {
    return getTeam(tenant, env);
  }
  if (path === "/api/team/invite" && method === "POST") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    return inviteTeamMember(request, tenant, auth, env);
  }
  const inviteCancelMatch = path.match(/^\/api\/team\/invite\/([^/]+)$/);
  if (inviteCancelMatch && method === "DELETE") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    return cancelInvite(tenant, inviteCancelMatch[1], env);
  }
  const teamMemberMatch = path.match(/^\/api\/team\/([^/]+)$/);
  if (teamMemberMatch && method === "DELETE") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    return removeTeamMember(tenant, auth, teamMemberMatch[1], env);
  }

  // ── Packers ───────────────────────────────────────────────────
  if (path === "/api/packers") {
    if (method === "GET") return getPackers(tenant, env);
    if (method === "POST") return createPacker(request, tenant, env);
  }
  if (path === "/api/packers/sync" && method === "POST") {
    return syncPackers(request, tenant, env);
  }
  const packerMatch = path.match(/^\/api\/packers\/([^/]+)$/);
  if (packerMatch) {
    const id = decodeURIComponent(packerMatch[1]);
    if (method === "PATCH") return updatePacker(request, tenant, id, env);
    if (method === "DELETE") return deletePacker(tenant, id, env);
  }

  // ── Sessions ──────────────────────────────────────────────────
  if (path === "/api/sessions") {
    if (method === "GET") return getSessions(request, tenant, env);
    if (method === "POST") return createSession(request, tenant, env);
  }
  const sessionMatch = path.match(/^\/api\/sessions\/([^/]+)$/);
  if (sessionMatch) {
    if (method === "PATCH")
      return updateSession(request, tenant, sessionMatch[1], env);
  }

  // ── Payroll (days, rates, notes — one record per account) ─────
  if (path === "/api/payroll/receipt" && method === "PUT") {
    const denied = requirePayroll(auth);
    if (denied) return denied;
    return savePayrollReceipt(request, tenant, env);
  }
  if (path === "/api/payroll" && (method === "GET" || method === "PUT")) {
    const denied = requirePayroll(auth);
    if (denied) return denied;
    if (method === "GET") return getPayroll(tenant, env);
    return savePayroll(request, tenant, env);
  }

  // ── Orders ────────────────────────────────────────────────────
  if (path === "/api/orders") {
    if (method === "GET") return getOrders(request, tenant, env, ctx);
    if (method === "POST") return createOrders(request, tenant, env);
  }
  if (path === "/api/external-orders/test" && method === "POST") {
    return createExternalTestOrder(tenant, env);
  }
  const orderMatch = path.match(/^\/api\/orders\/([^/]+)$/);
  if (orderMatch) {
    const id = orderMatch[1];
    if (method === "PATCH") return updateOrder(request, tenant, id, env);
    if (method === "DELETE") return deleteOrder(tenant, id, env);
  }
  const labelMatch = path.match(/^\/api\/orders\/([^/]+)\/label$/);
  if (labelMatch) {
    const id = labelMatch[1];
    if (method === "GET") return getOrderLabel(tenant, id, env);
    if (method === "PUT" || method === "POST") return putOrderLabel(request, tenant, id, env);
  }
  if (path === "/api/orders/clear" && method === "POST") {
    return clearOrders(tenant, env);
  }
  if (path === "/api/orders/close-day" && method === "POST") {
    return closeImportDay(request, tenant, env);
  }

  // ── Vehicle ───────────────────────────────────────────────────
  if (path === "/api/vehicle/trips") {
    const denied = requireFeature(tenant, "vehicle");
    if (denied) return denied;
    if (method === "GET") return getTrips(tenant, env);
    if (method === "POST") return createTrip(request, tenant, env);
  }
  const tripMatch = path.match(/^\/api\/vehicle\/trips\/([^/]+)$/);
  if (tripMatch) {
    const denied = requireFeature(tenant, "vehicle");
    if (denied) return denied;
    if (method === "DELETE") return deleteTrip(tenant, tripMatch[1], env);
  }

  // ── Returns ───────────────────────────────────────────────────
  if (path === "/api/returns") {
    const denied = requireFeature(tenant, "returns");
    if (denied) return denied;
    if (method === "GET") return getReturns(tenant, env);
    if (method === "POST") return createReturn(request, tenant, env);
  }
  const returnMatch = path.match(/^\/api\/returns\/([^/]+)$/);
  if (returnMatch) {
    const denied = requireFeature(tenant, "returns");
    if (denied) return denied;
    if (method === "DELETE") return deleteReturn(tenant, returnMatch[1], env);
  }

  // ── Receiving log ─────────────────────────────────────────────
  if (path === "/api/receiving") {
    if (method === "GET") return getReceiving(tenant, env);
    if (method === "POST") return createReceiving(request, tenant, env);
  }

  // ── Pack proof (every carrier, kept 45 days) ──────────────────
  if (path === "/api/pack-proofs") {
    if (method === "GET") return getPackProofs(request, tenant, env);
    if (method === "POST") return createPackProof(request, tenant, env);
  }

  // ── Owner mail (platform operator only, signed-up accounts only) ─
  if (path === "/api/owner-mail") {
    if (method === "GET") return listOwnerMail(auth, env);
    if (method === "POST") return sendOwnerMail(request, auth, env);
  }

  // ── FBA ───────────────────────────────────────────────────────
  if (path === "/api/fba") {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    if (method === "GET") return getFBA(tenant, env);
    if (method === "POST") return createFBA(request, tenant, env);
  }
  const fbaMatch = path.match(/^\/api\/fba\/([^/]+)$/);
  if (fbaMatch) {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    if (method === "DELETE") return deleteFBA(tenant, fbaMatch[1], env);
  }

  // ── Order history stats — how far back data goes, for reference when ──
  // scanning leftover physical labels at Pack Station ────────────────────
  if (path === "/api/orders/stats" && method === "GET") {
    const stats = await env.DB.prepare(
      `SELECT COUNT(*) as count, MIN(imported_at) as oldest, MAX(imported_at) as newest
       FROM orders WHERE tenant_id = ?`
    )
      .bind(tenant.id)
      .first();
    return json({
      count: stats?.count || 0,
      oldest: stats?.oldest || null,
      newest: stats?.newest || null,
    });
  }

  // ── Per-day import history — lets you see exactly how many labels came ──
  // in on which day, to spot gaps or confirm a specific day's batch ────────
  if (path === "/api/orders/history" && method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT date(imported_at) as day, COUNT(*) as count
       FROM orders WHERE tenant_id = ?
       GROUP BY day ORDER BY day DESC LIMIT 30`
    )
      .bind(tenant.id)
      .all();
    return json({ days: results });
  }

  if (path === "/api/orders/aliases" && method === "POST") {
    return saveAliasBatch(request, tenant, env);
  }
  if (path === "/api/orders/lookup" && method === "GET") {
    const url = new URL(request.url);
    const raw = url.searchParams.get("tracking") || "";
    const repair = backfillUpsCountrySuffix(env, tenant.id).catch(() => 0);
    if (ctx && ctx.waitUntil) ctx.waitUntil(repair);
    else await repair;
    const codes = upsLookupCodes(raw);
    if (!codes.length) return err("tracking is required");
    const hits = await ordersByCodes(env, tenant.id, codes);
    const seen = new Set();
    const found = [];
    for (const code of codes) {
      const row = hits[code];
      if (row && row.id && !seen.has(row.id)) {
        seen.add(row.id);
        found.push(row);
      }
    }
    let order = found[0] || null;
    if (found.length > 1) {
      const detailed = [];
      for (const row of found.slice(0, 6)) {
        const full = await env.DB.prepare(
          `SELECT * FROM orders WHERE tenant_id = ? AND id = ?`
        ).bind(tenant.id, row.id).first();
        const { results: skus } = await env.DB.prepare(
          `SELECT sku, qty FROM order_skus WHERE tenant_id = ? AND order_id = ?`
        ).bind(tenant.id, row.id).all();
        detailed.push({ ...(full || row), skus: skus || [], track_aliases: [] });
      }
      return json({ ambiguous: true, orders: detailed });
    }
    const compact = normalizeTracking(raw);
    if (!order && compact.length === 12) {
      order = await env.DB.prepare(
        `SELECT * FROM orders WHERE tenant_id = ? AND imported_at >= date('now', '-14 day')
           AND (
             REPLACE(UPPER(tracking), 'FEDEX-', '') = ?
             OR UPPER(tracking) = ?
           )
         ORDER BY imported_at DESC LIMIT 1`
      ).bind(tenant.id, compact, "FEDEX-" + compact).first();
    }
    if (!order) return json({ order: null });
    if (!order.carrier && order.id) {
      order = await env.DB.prepare(
        `SELECT * FROM orders WHERE tenant_id = ? AND id = ?`
      ).bind(tenant.id, order.id).first();
    }
    const { results: skus } = await env.DB.prepare(
      `SELECT sku, qty FROM order_skus WHERE tenant_id = ? AND order_id = ?`
    )
      .bind(tenant.id, order.id)
      .all();
    const [withAlias] = await attachAliases([order], tenant, env);
    return json({ order: { ...(withAlias || order), skus } });
  }

  if (path === "/api/orders/status" && method === "GET") {
    return getOrderStatus(request, tenant, env);
  }

  // ── Out-of-stock log — kept indefinitely (at least 7 days, no auto-purge) ──
  if (path === "/api/out-of-stock" && method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT * FROM out_of_stock_log WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 1000`
    )
      .bind(tenant.id)
      .all();
    return json({ items: results });
  }
  if (path === "/api/out-of-stock" && method === "POST") {
    const b = await request.json().catch(() => ({}));
    if (!b.tracking) return err("tracking is required");
    const id = uuid();
    await env.DB.prepare(
      `INSERT INTO out_of_stock_log (id, tenant_id, tracking, sku, carrier, order_id, reported_by, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        tenant.id,
        b.tracking,
        b.sku || "",
        b.carrier || "",
        b.order_id || null,
        b.reported_by || auth.userEmail || "",
        b.notes || ""
      )
      .run();
    return json({ id }, 201);
  }
  const oosMatch = path.match(/^\/api\/out-of-stock\/([^/]+)$/);
  if (oosMatch && method === "DELETE") {
    await env.DB.prepare(
      `DELETE FROM out_of_stock_log WHERE id = ? AND tenant_id = ?`
    )
      .bind(oosMatch[1], tenant.id)
      .run();
    return json({ ok: true });
  }

  // ── In-app feedback / support ───────────────────────────────────
  if (path === "/api/feedback" && method === "POST") {
    const b = await request.json().catch(() => ({}));
    const message = (b.message || "").trim();
    if (!message || message.length < 3) return err("Please describe the issue or request");
    if (message.length > 4000) return err("Message too long (max 4000 characters)");

    const id = uuid();
    const debugLog = typeof b.debug_log === "string" ? b.debug_log.slice(-8000) : "";
    await env.DB.prepare(
      `INSERT INTO feedback
         (id, tenant_id, user_id, user_email, user_name, page, category, message, debug_log, user_agent, app_version)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        tenant.id,
        auth.userId || null,
        auth.userEmail || b.user_email || "",
        b.user_name || "",
        (b.page || "").slice(0, 80),
        (b.category || "general").slice(0, 40),
        message,
        debugLog,
        (b.user_agent || "").slice(0, 300),
        (b.app_version || "").slice(0, 40)
      )
      .run();

    return json({ id, ok: true }, 201);
  }

  // Owner can list recent feedback for their own tenant
  if (path === "/api/feedback" && method === "GET") {
    const denied = requireOwner(auth);
    if (denied) return denied;
    const { results } = await env.DB.prepare(
      `SELECT id, user_email, user_name, page, category, message, status, created_at
       FROM feedback WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100`
    )
      .bind(tenant.id)
      .all();
    return json({ items: results || [] });
  }

  // ── FBA Outbound grid (flat, spreadsheet-style) ─────────────────
  if (path === "/api/fba-grid/batches") {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    if (method === "GET") return getFbaBatches(tenant, env);
    if (method === "POST") return createFbaBatch(request, tenant, env);
  }
  const fbaBatchDeleteMatch = path.match(/^\/api\/fba-grid\/batches\/([^/]+)$/);
  if (fbaBatchDeleteMatch && method === "DELETE") {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    return deleteFbaBatch(tenant, fbaBatchDeleteMatch[1], env);
  }
  if (path === "/api/fba-grid") {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    if (method === "GET") return getFbaGrid(request, tenant, env);
    if (method === "POST") return createFbaGridRow(request, tenant, env);
  }
  const fbaGridMatch = path.match(/^\/api\/fba-grid\/([^/]+)$/);
  if (fbaGridMatch) {
    const denied = requireFeature(tenant, "fba");
    if (denied) return denied;
    if (method === "PATCH") return updateFbaGridRow(request, tenant, fbaGridMatch[1], env);
    if (method === "DELETE") return deleteFbaGridRow(tenant, fbaGridMatch[1], env);
  }

  // ── Recover bin ─────────────────────────────────────────────────
  if (path === "/api/trash" && method === "GET") {
    return listTrash(request, tenant, env);
  }
  const trashRestore = path.match(/^\/api\/trash\/([^/]+)\/restore$/);
  if (trashRestore && method === "POST") {
    return restoreTrash(tenant, trashRestore[1], env);
  }
  const trashOne = path.match(/^\/api\/trash\/([^/]+)$/);
  if (trashOne && method === "DELETE") {
    return purgeTrash(tenant, trashOne[1], env);
  }

  // ── Settings ──────────────────────────────────────────────────
  if (path === "/api/settings") {
    if (method === "GET") return getSettings(tenant, env);
    if (method === "POST") return saveSettings(request, tenant, env);
  }

  // ── Events (telemetry for AI learning) ────────────────────────
  if (path === "/api/events" && method === "POST") {
    return logEvent(request, tenant, auth, env);
  }

  // ── Insights (AI-generated, read by client) ───────────────────
  if (path === "/api/insights" && method === "GET") {
    return getInsights(tenant, env);
  }
  const insightReadMatch = path.match(/^\/api\/insights\/([^/]+)\/read$/);
  if (insightReadMatch && method === "POST") {
    return markInsightRead(tenant, insightReadMatch[1], env);
  }

  return err("Not found", 404);
}

// ══════════════════════════════════════════════════════════════════
//  HANDLERS
// ══════════════════════════════════════════════════════════════════

async function clerkPrimaryEmail(clerkUserId, env) {
  if (!env.CLERK_SECRET_KEY) return null;
  try {
    const resp = await fetch("https://api.clerk.com/v1/users/" + encodeURIComponent(clerkUserId), {
      headers: { Authorization: "Bearer " + env.CLERK_SECRET_KEY },
    });
    if (!resp.ok) return null;
    const user = await resp.json();
    const list = user.email_addresses || [];
    const primary = list.find((e) => e.id === user.primary_email_address_id) || list[0];
    return primary && primary.email_address ? String(primary.email_address).toLowerCase() : null;
  } catch (e) {
    return null;
  }
}

// ── Tenant registration (called after Clerk signup) ───────────────

async function notifyNewOwner(env, { name, email }) {
  const key = env.RESEND_API_KEY;
  const to = env.NOTIFY_EMAIL;
  if (!key || !to) return;
  const from = env.NOTIFY_FROM || "Warehub <onboarding@resend.dev>";
  await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + key,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject: "New Warehub account: " + name,
      text: name + " just started a Warehub trial.\nEmail: " + email + "\n",
    }),
  }).catch(() => {});
}

async function handleRegister(request, env, ctx) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const payload = token ? await verifyClerkJWT(token) : null;
  if (!payload || !payload.sub) return err("Sign in required", 401);

  const body = await request.json().catch(() => ({}));
  const clerkUserId = payload.sub;
  if (body.clerkUserId && body.clerkUserId !== clerkUserId) {
    return err("Account does not match the signed-in user", 403);
  }
  const email = await clerkPrimaryEmail(clerkUserId, env);
  if (!email) return err("Could not verify the account email", 401);
  const name = String(body.name || email).slice(0, 120);

  // Already-registered user (any role) — just return their tenant/role
  const existing = await env.DB.prepare(
    `SELECT u.tenant_id, u.role, t.plan, t.plan_expires_at, t.trial_started_at
     FROM users u JOIN tenants t ON t.id = u.tenant_id
     WHERE u.clerk_user_id = ?`
  )
    .bind(clerkUserId)
    .first();
  if (existing) {
    return json({
      tenantId: existing.tenant_id,
      plan: existing.plan || "trial",
      active: tenantIsActive(existing),
      role: existing.role,
      trialEndsAt: existing.plan === "trial" ? trialEndsAt(existing) : null,
      existing: true,
    });
  }

  // Check for a pending invite matching this email — join that tenant
  // instead of creating a brand new one.
  const invite = await env.DB.prepare(
    `SELECT i.id as inviteId, i.tenant_id, i.role, t.plan, t.plan_expires_at, t.trial_started_at
     FROM invites i JOIN tenants t ON t.id = i.tenant_id
     WHERE lower(i.email) = lower(?) AND i.accepted_at IS NULL`
  )
    .bind(email)
    .first();

  if (invite) {
    const userId = uuid();
    await env.DB.prepare(
      `INSERT INTO users (id, tenant_id, clerk_user_id, email, name, role)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(userId, invite.tenant_id, clerkUserId, email, name, invite.role || "packer")
      .run();
    await env.DB.prepare(
      `UPDATE invites SET accepted_at = unixepoch() WHERE id = ? AND tenant_id = ?`
    )
      .bind(invite.inviteId, invite.tenant_id)
      .run();

    return json({
      tenantId: invite.tenant_id,
      plan: invite.plan || "trial",
      active: tenantIsActive(invite),
      role: invite.role || "packer",
      trialEndsAt: invite.plan === "trial" ? trialEndsAt(invite) : null,
      existing: false,
    });
  }

  // Same email already has an account under a DIFFERENT Clerk identity —
  // this happens if someone re-signs-up after an auth widget hiccup, or
  // after a dev→production Clerk migration issues a new user id for the
  // same person. Attach to their existing tenant instead of silently
  // spinning up a new empty duplicate company (which is exactly what
  // happened before this check existed).
  const emailMatch = await env.DB.prepare(
    `SELECT u.tenant_id, u.role, t.plan, t.plan_expires_at, t.trial_started_at
     FROM users u JOIN tenants t ON t.id = u.tenant_id
     WHERE lower(u.email) = lower(?)
     ORDER BY u.id ASC LIMIT 1`
  )
    .bind(email)
    .first();

  if (emailMatch) {
    const userId = uuid();
    await env.DB.prepare(
      `INSERT INTO users (id, tenant_id, clerk_user_id, email, name, role)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(userId, emailMatch.tenant_id, clerkUserId, email, name, emailMatch.role)
      .run();

    return json({
      tenantId: emailMatch.tenant_id,
      plan: emailMatch.plan || "trial",
      active: tenantIsActive(emailMatch),
      role: emailMatch.role,
      trialEndsAt: emailMatch.plan === "trial" ? trialEndsAt(emailMatch) : null,
      existing: false,
      merged: true,
    });
  }

  // No invite — create a brand-new tenant, this user becomes the owner.
  // Start the 14-day free trial clock right now — this is the fix for the
  // trial never actually working before.
  const tenantId = uuid();
  const userId = uuid();
  const trialStartedAt = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    `INSERT INTO tenants (id, name, plan, trial_started_at) VALUES (?, ?, 'trial', ?)`
  )
    .bind(tenantId, name, trialStartedAt)
    .run();

  await env.DB.prepare(
    `INSERT INTO users (id, tenant_id, clerk_user_id, email, name, role)
     VALUES (?, ?, ?, ?, ?, 'owner')`
  )
    .bind(userId, tenantId, clerkUserId, email, name)
    .run();

  const notice = notifyNewOwner(env, { name, email });
  if (ctx && ctx.waitUntil) ctx.waitUntil(notice);
  else await notice;

  return json({
    tenantId,
    userId,
    plan: "trial",
    active: true,
    role: "owner",
    trialEndsAt: trialEndsAt({ trial_started_at: trialStartedAt }),
  }, 201);
}

// ── Team management ─────────────────────────────────────────────

async function getTeam(tenant, env) {
  const { results: members } = await env.DB.prepare(
    `SELECT id, name, email, role FROM users WHERE tenant_id = ? ORDER BY role DESC, name`
  )
    .bind(tenant.id)
    .all();

  const { results: pending } = await env.DB.prepare(
    `SELECT id, email, role, created_at FROM invites
     WHERE tenant_id = ? AND accepted_at IS NULL ORDER BY created_at DESC`
  )
    .bind(tenant.id)
    .all();

  return json({ members, pendingInvites: pending });
}

async function inviteTeamMember(request, tenant, auth, env) {
  const b = await request.json().catch(() => ({}));
  const email = (b.email || "").trim().toLowerCase();
  const role = b.role === "manager" ? "manager" : "packer"; // only owner/manager/packer allowed via invite
  if (!email || !email.includes("@")) return err("A valid email is required");

  const alreadyMember = await env.DB.prepare(
    `SELECT id FROM users WHERE tenant_id = ? AND lower(email) = ?`
  )
    .bind(tenant.id, email)
    .first();
  if (alreadyMember) return err("That email is already on your team");

  const existingInvite = await env.DB.prepare(
    `SELECT id FROM invites WHERE tenant_id = ? AND lower(email) = ? AND accepted_at IS NULL`
  )
    .bind(tenant.id, email)
    .first();
  if (existingInvite) return err("An invite is already pending for that email");

  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO invites (id, tenant_id, email, role, invited_by)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(id, tenant.id, email, role, auth.userId)
    .run();

  return json({ ok: true, id }, 201);
}

async function cancelInvite(tenant, inviteId, env) {
  await env.DB.prepare(
    `DELETE FROM invites WHERE id = ? AND tenant_id = ? AND accepted_at IS NULL`
  )
    .bind(inviteId, tenant.id)
    .run();
  return json({ ok: true });
}

async function removeTeamMember(tenant, auth, userId, env) {
  if (userId === auth.userId) return err("You can't remove yourself");
  const target = await env.DB.prepare(
    `SELECT role FROM users WHERE id = ? AND tenant_id = ?`
  )
    .bind(userId, tenant.id)
    .first();
  if (!target) return err("Team member not found", 404);
  if (target.role === "owner") return err("Can't remove the account owner");

  await env.DB.prepare(`DELETE FROM users WHERE id = ? AND tenant_id = ?`)
    .bind(userId, tenant.id)
    .run();
  return json({ ok: true });
}

// ── Packers ───────────────────────────────────────────────────────

async function getPackers(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM packers WHERE tenant_id = ? ORDER BY name`
  )
    .bind(tenant.id)
    .all();

  const { results: sessions } = await env.DB.prepare(
    `SELECT * FROM packer_sessions
     WHERE tenant_id = ? AND clock_in >= datetime('now', '-8 days')
     ORDER BY clock_in DESC`
  )
    .bind(tenant.id)
    .all();

  const sessionMap = {};
  for (const s of sessions) {
    if (!sessionMap[s.packer_id]) sessionMap[s.packer_id] = [];
    sessionMap[s.packer_id].push({
      clockIn: s.clock_in,
      clockOut: s.clock_out,
      id: s.id,
    });
  }

  return json({
    packers: results.map((p) => ({
      ...p,
      is_manager: !!p.is_manager,
      online: !!p.online,
      shiftSessions: sessionMap[p.id] || [],
    })),
  });
}

async function syncPackers(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const list = Array.isArray(b.packers) ? b.packers : [];
  const deleteIds = Array.isArray(b.deleteIds) ? b.deleteIds.filter(Boolean) : [];
  for (const id of deleteIds) {
    await deletePacker(tenant, id, env);
  }

  if (!list.length) return json({ ok: true, synced: 0 });

  const limits = planLimitsFor(tenant);
  const { count: existingCount } = await env.DB.prepare(
    `SELECT COUNT(*) as count FROM packers WHERE tenant_id = ?`
  )
    .bind(tenant.id)
    .first();
  let currentCount = existingCount;

  for (const p of list) {
    const existing = await env.DB.prepare(
      `SELECT id FROM packers WHERE id = ? AND tenant_id = ?`
    )
      .bind(p.id, tenant.id)
      .first();

    if (existing) {
      await env.DB.prepare(
        `UPDATE packers SET name=?,color=?,pin=?,is_manager=?,online=?,
          daily_orders_date=?,daily_orders_completed=? WHERE id=? AND tenant_id=?`
      )
        .bind(
          p.name || "",
          p.color || "#4a9eff",
          p.pin || null,
          p.is_manager ? 1 : 0,
          p.online ? 1 : 0,
          p.dailyOrdersDate || "",
          p.dailyOrdersCompleted || 0,
          p.id,
          tenant.id
        )
        .run();
    } else {
      if (currentCount >= limits.maxPackers) {
        // Skip packers beyond the plan's limit rather than failing the
        // whole sync batch — the rest of the list still gets synced.
        continue;
      }
      await env.DB.prepare(
        `INSERT INTO packers (id,tenant_id,name,color,pin,is_manager,online,
          daily_orders_date,daily_orders_completed)
         VALUES (?,?,?,?,?,?,?,?,?)`
      )
        .bind(
          p.id,
          tenant.id,
          p.name || "",
          p.color || "#4a9eff",
          p.pin || null,
          p.is_manager ? 1 : 0,
          p.online ? 1 : 0,
          p.dailyOrdersDate || "",
          p.dailyOrdersCompleted || 0
        )
        .run();
      currentCount++;
    }

    if (Array.isArray(p.shiftSessions)) {
      for (const s of p.shiftSessions) {
        const clockIn = s.clockIn ? new Date(s.clockIn).toISOString() : null;
        const clockOut = s.clockOut ? new Date(s.clockOut).toISOString() : null;
        if (!clockIn) continue;
        const sessionId = "SES-" + p.id + "-" + new Date(s.clockIn).getTime();
        const existSes = await env.DB.prepare(
          `SELECT id FROM packer_sessions WHERE id = ? AND tenant_id = ?`
        )
          .bind(sessionId, tenant.id)
          .first();
        if (!existSes) {
          await env.DB.prepare(
            `INSERT INTO packer_sessions (id,tenant_id,packer_id,clock_in,clock_out)
             VALUES (?,?,?,?,?)`
          )
            .bind(sessionId, tenant.id, p.id, clockIn, clockOut)
            .run();
        } else if (clockOut) {
          await env.DB.prepare(
            `UPDATE packer_sessions SET clock_out=? WHERE id=? AND tenant_id=?`
          )
            .bind(clockOut, sessionId, tenant.id)
            .run();
        }
      }
    }
  }
  return json({ ok: true, synced: list.length });
}

async function createPacker(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  if (!b.name) return err("name is required");

  const limits = planLimitsFor(tenant);
  const { count } = await env.DB.prepare(
    `SELECT COUNT(*) as count FROM packers WHERE tenant_id = ?`
  )
    .bind(tenant.id)
    .first();
  if (count >= limits.maxPackers) {
    return err(
      `Your ${tenant.plan} plan allows up to ${limits.maxPackers} packers. Upgrade to add more.`,
      403
    );
  }

  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO packers (id, tenant_id, name, color, pin, is_manager)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      b.name,
      b.color || "#4a9eff",
      b.pin || null,
      b.is_manager ? 1 : 0
    )
    .run();
  return json({ id }, 201);
}

async function updatePacker(request, tenant, packerId, env) {
  const b = await request.json().catch(() => ({}));
  const allowed = [
    "name",
    "color",
    "pin",
    "is_manager",
    "online",
    "daily_orders_date",
    "daily_orders_completed",
  ];
  const fields = [],
    values = [];
  for (const key of allowed) {
    if (key in b) {
      fields.push(`${key} = ?`);
      values.push(typeof b[key] === "boolean" ? (b[key] ? 1 : 0) : b[key]);
    }
  }
  if (!fields.length) return err("Nothing to update");
  values.push(packerId, tenant.id);
  await env.DB.prepare(
    `UPDATE packers SET ${fields.join(", ")} WHERE id = ? AND tenant_id = ?`
  )
    .bind(...values)
    .run();
  return json({ ok: true });
}

async function deletePacker(tenant, packerId, env) {
  const row = await env.DB.prepare(
    `SELECT name FROM packers WHERE id = ? AND tenant_id = ?`
  )
    .bind(packerId, tenant.id)
    .first();

  let ids = [packerId];
  if (row && row.name) {
    const { results } = await env.DB.prepare(
      `SELECT id FROM packers WHERE tenant_id = ? AND lower(name) = lower(?)`
    )
      .bind(tenant.id, row.name)
      .all();
    ids = (results || []).map((r) => r.id);
    if (!ids.includes(packerId)) ids.push(packerId);
  }

  for (const id of ids) {
    await env.DB.prepare(
      `DELETE FROM packer_sessions WHERE packer_id = ? AND tenant_id = ?`
    )
      .bind(id, tenant.id)
      .run();
    await env.DB.prepare(
      `UPDATE orders SET assigned_to = NULL WHERE assigned_to = ? AND tenant_id = ?`
    )
      .bind(id, tenant.id)
      .run();
    await env.DB.prepare(
      `UPDATE orders SET packed_by = NULL WHERE packed_by = ? AND tenant_id = ?`
    )
      .bind(id, tenant.id)
      .run();
    await env.DB.prepare(`DELETE FROM packers WHERE id = ? AND tenant_id = ?`)
      .bind(id, tenant.id)
      .run();
  }
  return json({ ok: true });
}
// ── Sessions ──────────────────────────────────────────────────────

async function getSessions(request, tenant, env) {
  const url = new URL(request.url);
  const since =
    url.searchParams.get("since") ||
    new Date(Date.now() - 8 * 24 * 3600000).toISOString();
  const { results } = await env.DB.prepare(
    `SELECT * FROM packer_sessions
     WHERE tenant_id = ? AND clock_in >= ?
     ORDER BY clock_in DESC`
  )
    .bind(tenant.id, since)
    .all();
  return json({ sessions: results });
}

async function createSession(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  if (!b.packer_id || !b.clock_in)
    return err("packer_id and clock_in required");
  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO packer_sessions (id, tenant_id, packer_id, clock_in)
     VALUES (?, ?, ?, ?)`
  )
    .bind(id, tenant.id, b.packer_id, b.clock_in)
    .run();
  return json({ id }, 201);
}

async function updateSession(request, tenant, sessionId, env) {
  const b = await request.json().catch(() => ({}));
  if (!b.clock_out) return err("clock_out required");
  await env.DB.prepare(
    `UPDATE packer_sessions SET clock_out = ?
     WHERE id = ? AND tenant_id = ?`
  )
    .bind(b.clock_out, sessionId, tenant.id)
    .run();
  return json({ ok: true });
}

async function ensurePayrollTable(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS payroll_store (
      tenant_id TEXT PRIMARY KEY,
      data TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`
  ).run();
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS payroll_receipts (
      tenant_id TEXT NOT NULL,
      employee_id TEXT NOT NULL,
      week TEXT NOT NULL,
      amount REAL,
      signed_at TEXT,
      signed_name TEXT,
      paid_by TEXT,
      signature TEXT,
      PRIMARY KEY (tenant_id, employee_id, week)
    )`
  ).run();
}

function cleanPayrollEmployees(list) {
  return (Array.isArray(list) ? list : []).slice(0, 200).map((e) => {
    const days = {};
    const srcDays = e && e.days && typeof e.days === "object" ? e.days : {};
    Object.keys(srcDays).slice(0, 800).forEach((key) => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(key)) return;
      const cell = srcDays[key] || {};
      days[key] = {
        in: String(cell.in || "").slice(0, 8),
        out: String(cell.out || "").slice(0, 8),
        brk: Math.max(0, Number(cell.brk) || 0),
      };
    });
    const notes = {};
    const srcNotes = e && e.notes && typeof e.notes === "object" ? e.notes : {};
    Object.keys(srcNotes).slice(0, 120).forEach((key) => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(key)) return;
      notes[key] = String(srcNotes[key] || "").slice(0, 500);
    });
    return {
      id: String((e && e.id) || "").slice(0, 80),
      name: String((e && e.name) || "").slice(0, 80),
      role: String((e && e.role) || "Part-time").slice(0, 40),
      rate: Math.max(0, Number(e && e.rate) || 0),
      archived: !!(e && e.archived),
      packerId: String((e && e.packerId) || "").slice(0, 80),
      notes,
      days,
    };
  }).filter((e) => e.id && e.name);
}

async function getPayroll(tenant, env) {
  await ensurePayrollTable(env);
  const row = await env.DB.prepare(
    `SELECT data, updated_at FROM payroll_store WHERE tenant_id = ?`
  ).bind(tenant.id).first();
  let data = {};
  try { data = JSON.parse((row && row.data) || "{}"); } catch (e) { data = {}; }
  const since = new Date(Date.now() - 200 * 86400000).toISOString().slice(0, 10);
  const { results } = await env.DB.prepare(
    `SELECT employee_id, week, amount, signed_at, signed_name, paid_by, signature
     FROM payroll_receipts WHERE tenant_id = ? AND week >= ?`
  ).bind(tenant.id, since).all();
  return json({
    employees: cleanPayrollEmployees(data.employees),
    receipts: (results || []).map((r) => ({
      employeeId: r.employee_id,
      week: r.week,
      amount: r.amount,
      signedAt: r.signed_at,
      signedName: r.signed_name,
      paidBy: r.paid_by,
      signature: r.signature,
    })),
    updated_at: row ? row.updated_at || null : null,
  });
}

async function savePayrollReceipt(request, tenant, env) {
  await ensurePayrollTable(env);
  const b = await request.json().catch(() => ({}));
  const employeeId = String(b.employeeId || "").slice(0, 80);
  const week = String(b.week || "");
  const signature = String(b.signature || "");
  if (!employeeId || !/^\d{4}-\d{2}-\d{2}$/.test(week)) return err("employee and week are required");
  if (!signature.startsWith("data:image/png;base64,") || signature.length > 150000) {
    return err("A signature is required");
  }
  await env.DB.prepare(
    `INSERT INTO payroll_receipts
      (tenant_id, employee_id, week, amount, signed_at, signed_name, paid_by, signature)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant_id, employee_id, week) DO UPDATE SET
       amount = excluded.amount,
       signed_at = excluded.signed_at,
       signed_name = excluded.signed_name,
       paid_by = excluded.paid_by,
       signature = excluded.signature`
  ).bind(
    tenant.id,
    employeeId,
    week,
    Math.max(0, Number(b.amount) || 0),
    String(b.signedAt || new Date().toISOString()).slice(0, 40),
    String(b.signedName || "").slice(0, 80),
    String(b.paidBy || "").slice(0, 80),
    signature
  ).run();
  return json({ ok: true });
}

async function savePayroll(request, tenant, env) {
  await ensurePayrollTable(env);
  const b = await request.json().catch(() => ({}));
  const employees = cleanPayrollEmployees(b.employees);
  if (!employees.length && !b.allowEmpty) return json({ ok: true, skipped: true });
  const updated_at = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO payroll_store (tenant_id, data, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(tenant_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`
  ).bind(tenant.id, JSON.stringify({ employees }), updated_at).run();
  return json({ ok: true, updated_at });
}

// ── Orders ────────────────────────────────────────────────────────

let orderDayIndexReady = false;
function shiftISODate(day, delta) {
  const parts = String(day || "").split("-").map(Number);
  const dt = new Date(Date.UTC(parts[0], (parts[1] || 1) - 1, (parts[2] || 1) + delta));
  return dt.toISOString().slice(0, 10);
}
async function ensureOrderDayIndex(env) {
  if (orderDayIndexReady) return;
  await env.DB.prepare(
    `CREATE INDEX IF NOT EXISTS idx_orders_tenant_day ON orders(tenant_id, imported_at)`
  ).run();
  await ensureExternalOrderColumns(env);
  orderDayIndexReady = true;
}

let externalColsReady = false;
async function ensureExternalOrderColumns(env) {
  if (externalColsReady) return;
  const cols = [
    ["source", "TEXT DEFAULT 'label'"],
    ["buyer_name", "TEXT"],
    ["buyer_email", "TEXT"],
    ["ship_address", "TEXT"],
    ["ship_city", "TEXT"],
    ["ship_state", "TEXT"],
    ["ship_zip", "TEXT"],
    ["order_total_cents", "INTEGER"],
    ["external_id", "TEXT"],
    ["paid_at", "TEXT"],
    ["currency", "TEXT"],
    ["external_order_number", "TEXT"],
    ["note", "TEXT"],
  ];
  for (const [name, def] of cols) {
    try { await env.DB.prepare(`ALTER TABLE orders ADD COLUMN ${name} ${def}`).run(); } catch (e) {}
  }
  try {
    await env.DB.prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_external ON orders(tenant_id, external_id) WHERE external_id IS NOT NULL`
    ).run();
  } catch (e) {}
  externalColsReady = true;
}

let orderLabelsReady = false;
let trackingAliasesReady = false;
function normalizeTracking(s) {
  return String(s || "").toUpperCase().replace(/[^0-9A-Z]/g, "");
}
// TRACK_CANON — barcode is the 18-character 1Z. Country suffix is decoration.
// O and 0 compare equal only in the account segment (positions 3-8).
function storedTrackingValue(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  const upper = text.toUpperCase();
  const page = upper.match(/_P\d+$/);
  const base = page ? upper.slice(0, upper.length - page[0].length) : upper;
  const n = base.replace(/[^0-9A-Z]/g, "");
  const m = n.match(/^(1Z[0-9A-Z]{16})(US|IU|CA|MX)$/);
  if (!m) return text;
  return m[1] + (page ? page[0] : "");
}
function upsCore(raw) {
  const upper = String(raw || "").toUpperCase().trim().replace(/_P\d+$/, "");
  const n = upper.replace(/[^0-9A-Z]/g, "");
  const m = n.match(/^(1Z[0-9A-Z]{16})(US|IU|CA|MX)?$/);
  return m ? m[1] : "";
}
function upsAccountVariants(core) {
  if (!/^1Z[0-9A-Z]{16}$/.test(core)) return [];
  const account = core.slice(2, 8).split("");
  const idxs = [];
  account.forEach((ch, i) => { if (ch === "O" || ch === "0") idxs.push(i); });
  const out = [core];
  const combos = 1 << Math.min(idxs.length, 6);
  for (let mask = 1; mask < combos; mask++) {
    const chars = account.slice();
    for (let b = 0; b < idxs.length && b < 6; b++) {
      if (mask & (1 << b)) {
        const i = idxs[b];
        chars[i] = chars[i] === "O" ? "0" : "O";
      }
    }
    const v = core.slice(0, 2) + chars.join("") + core.slice(8);
    if (out.indexOf(v) < 0) out.push(v);
  }
  return out;
}
function ups1ZOk(trk) {
  if (!/^1Z[A-Z0-9]{16}$/.test(trk)) return false;
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const values = [2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7];
  const map = {};
  for (let i = 0; i < 10; i++) map[String(i)] = i;
  for (let i = 0; i < 26; i++) map[letters.charAt(i)] = values[i];
  const body = trk.slice(2, 17);
  let sum = 0;
  for (let i = 0; i < body.length; i++) {
    const v = map[body.charAt(i)];
    if (v == null) return false;
    sum += i % 2 === 0 ? v : v * 2;
  }
  return (10 - (sum % 10)) % 10 === parseInt(trk.charAt(17), 10);
}
function upsMatchKey(raw) {
  const core = upsCore(raw);
  if (!core) return "";
  return core.slice(0, 2) + core.slice(2, 8).replace(/O/g, "0") + core.slice(8);
}
function preferredUpsStored(raw) {
  const text = storedTrackingValue(raw);
  const core = upsCore(raw);
  if (!core) return text || String(raw || "").trim();
  const page = String(text || "").toUpperCase().match(/_P\d+$/);
  const good = upsAccountVariants(core).filter(ups1ZOk);
  const chosen = good.length === 1 ? good[0] : core;
  return chosen + (page ? page[0] : "");
}
function upsIdentityCodes(raw) {
  const codes = [];
  function add(v) {
    v = normalizeTracking(v);
    if (v && codes.indexOf(v) < 0) codes.push(v);
  }
  add(raw);
  const core = upsCore(raw);
  if (core) {
    add(core);
    ["US", "IU", "CA", "MX"].forEach((s) => add(core + s));
  }
  return codes;
}
function upsLookupCodes(raw) {
  const codes = [];
  function add(v) {
    v = String(v || "").toUpperCase().replace(/[^0-9A-Z]/g, "");
    if (v && v.length >= 8 && v.length <= 40 && codes.indexOf(v) < 0) codes.push(v);
  }
  extractTrackingCandidates(raw).forEach(add);
  upsIdentityCodes(raw).forEach(add);
  const core = upsCore(raw);
  upsAccountVariants(core).forEach((variant) => {
    if (variant === core) return;
    add(variant);
    ["US", "IU", "CA", "MX"].forEach((s) => add(variant + s));
  });
  return codes;
}
const upsSuffixDone = new Map();
const finishedProofDone = new Map();
async function packerName(env, tenantId, packedBy) {
  const raw = String(packedBy || "").trim();
  if (!raw) return "";
  const row = await env.DB.prepare(
    `SELECT name FROM packers WHERE tenant_id = ? AND (id = ? OR lower(name) = lower(?))`
  ).bind(tenantId, raw, raw).first();
  return (row && row.name) || raw;
}
async function rememberFinishedProof(env, tenantId, order, sku) {
  if (!order) return false;
  await ensurePackProofTable(env);
  const tracking = preferredUpsStored(order.tracking) || String(order.tracking || "").trim();
  if (!tracking) return false;
  const when = String(order.completed_at || "").trim();
  if (!when) return false;
  const who = await packerName(env, tenantId, order.packed_by);
  const existing = await env.DB.prepare(
    `SELECT id, packer FROM pack_proofs
     WHERE tenant_id = ? AND (upper(tracking) = ? OR upper(tracking) = ?)
     LIMIT 1`
  ).bind(tenantId, tracking.toUpperCase(), String(order.tracking || "").toUpperCase()).first();
  if (existing) {
    if (who && !String(existing.packer || "").trim()) {
      await env.DB.prepare(
        `UPDATE pack_proofs SET packer = ? WHERE id = ? AND tenant_id = ?`
      ).bind(who, existing.id, tenantId).run();
    }
    return false;
  }
  await env.DB.prepare(
    `INSERT INTO pack_proofs (id, tenant_id, tracking, carrier, packer, sku, raw_scan, packed_at)
     VALUES (?, ?, ?, ?, ?, ?, 'packed order', ?)`
  ).bind(
    uuid(),
    tenantId,
    tracking.slice(0, 80),
    order.carrier || "",
    who,
    sku || "",
    when
  ).run();
  return true;
}
async function backfillFinishedProofs(env, tenantId) {
  if (finishedProofDone.has(tenantId)) return finishedProofDone.get(tenantId);
  const run = (async () => {
    const { results } = await env.DB.prepare(
      `SELECT id, tracking, carrier, packed_by, completed_at FROM orders
       WHERE tenant_id = ? AND lower(status) = 'done'
         AND completed_at IS NOT NULL AND completed_at != ''
         AND imported_at >= datetime('now', '-3 days')`
    ).bind(tenantId).all();
    let made = 0;
    for (const row of results || []) {
      const skus = await env.DB.prepare(
        `SELECT sku FROM order_skus WHERE tenant_id = ? AND order_id = ?`
      ).bind(tenantId, row.id).all();
      const sku = (skus.results || []).map((s) => s.sku).filter(Boolean).join(", ");
      if (await rememberFinishedProof(env, tenantId, row, sku)) made++;
    }
    return made;
  })();
  finishedProofDone.set(tenantId, run);
  return run;
}
async function backfillUpsCountrySuffix(env, tenantId) {
  if (upsSuffixDone.has(tenantId)) {
    await upsSuffixDone.get(tenantId);
    return 0;
  }
  const run = (async () => {
    const { results } = await env.DB.prepare(
      `SELECT id, tracking, status FROM orders
       WHERE tenant_id = ? AND upper(substr(tracking, 1, 2)) = '1Z'`
    ).bind(tenantId).all();
    const rows = results || [];
    const pending = rows.filter((r) => !r.status || String(r.status).toLowerCase() === "pending");
    const rest = rows.filter((r) => r.status && String(r.status).toLowerCase() !== "pending");
    let changed = 0;
    for (const row of pending.concat(rest)) {
      const tracking = String(row.tracking || "").toUpperCase();
      const preferred = preferredUpsStored(tracking);
      if (!preferred || preferred === tracking) continue;
      const clash = await env.DB.prepare(
        `SELECT id FROM orders WHERE tenant_id = ? AND upper(tracking) = ? AND id != ?`
      ).bind(tenantId, preferred, row.id).first();
      const keep = [tracking, upsCore(tracking), preferred].filter(Boolean);
      if (clash) {
        await saveOrderAliases(env, tenantId, row.id, keep, "normalize");
        continue;
      }
      await env.DB.prepare(
        `UPDATE orders SET tracking = ? WHERE id = ? AND tenant_id = ?`
      ).bind(preferred, row.id, tenantId).run();
      await saveOrderAliases(env, tenantId, row.id, keep, "normalize");
      changed++;
    }
    return changed;
  })();
  upsSuffixDone.set(tenantId, run);
  return run;
}
function isUspsPic(v) {
  return /^9[2345]\d{18}$/.test(v) || /^9[2345]\d{20}$/.test(v) || /^9[2345]\d{24}$/.test(v);
}
function uspsPicOk(pic) {
  if (!isUspsPic(pic)) return false;
  const body = pic.slice(0, -1);
  let sum = 0;
  let weight = 3;
  for (let i = body.length - 1; i >= 0; i--) {
    sum += (body.charCodeAt(i) - 48) * weight;
    weight = weight === 3 ? 1 : 3;
  }
  return (10 - (sum % 10)) % 10 === pic.charCodeAt(pic.length - 1) - 48;
}
function extractTrackingCandidates(rawText) {
  const found = {};
  function add(v) {
    v = normalizeTracking(v);
    if (!v || found[v]) return;
    if (/^1Z[0-9A-Z]{16}$/.test(v) || isUspsPic(v)) found[v] = 1;
  }
  const text = String(rawText || "");
  const alnum = normalizeTracking(text);
  const reZ = /1Z[0-9A-Z]{16}/g;
  let mz;
  while ((mz = reZ.exec(alnum))) add(mz[0]);
  text.split(/[A-Za-z]+/).forEach((part) => {
    const digits = part.replace(/\D/g, "");
    if (!digits) return;
    if (/^(?:9[2345]\d{18}|9[2345]\d{20}|9[2345]\d{24})$/.test(digits)) add(digits);
    if (digits.length < 23 || digits.length > 40 || digits.slice(0, 3) !== "420") return;
    const rest = digits.slice(3);
    const options = [];
    [5, 9].forEach((zlen) => {
      [26, 22, 20].forEach((plen) => {
        if (rest.length < zlen + plen) return;
        const pic = rest.substr(zlen, plen);
        if (!isUspsPic(pic)) return;
        let longer = false;
        [26, 22, 20].forEach((n2) => {
          if (n2 <= plen || rest.length < zlen + n2) return;
          if (isUspsPic(rest.substr(zlen, n2))) longer = true;
        });
        if (longer) return;
        if (options.indexOf(pic) < 0) options.push(pic);
      });
    });
    const passed = options.filter(uspsPicOk);
    (passed.length ? passed : options).forEach(add);
  });
  return Object.keys(found);
}
function aliasCodesFromOrder(o) {
  const found = [];
  function add(v) {
    const n = normalizeTracking(v);
    if (!n || n.length < 8 || n.length > 40 || found.includes(n)) return;
    found.push(n);
  }
  const primary = normalizeTracking(o && o.tracking);
  if (primary) add(primary);
  extractTrackingCandidates(o && o.tracking).forEach(add);
  const rawPrimary = normalizeTracking(o && o.tracking);
  const core = upsCore(o && o.tracking);
  if (core) add(core);
  if (rawPrimary) add(rawPrimary);
  const extra = [].concat((o && o.trackAliases) || [], (o && o.track_aliases) || []);
  extra.forEach((v) => {
    extractTrackingCandidates(v).forEach(add);
    const n = normalizeTracking(v);
    if (/^1Z[0-9A-Z]{16}(US|IU|CA|MX)?$/.test(n) || isUspsPic(n)) add(n);
  });
  return found.filter((v) => v === primary || /^1Z[0-9A-Z]{16}(US|IU|CA|MX)?$/.test(v) || isUspsPic(v));
}
async function ensureTrackingAliases(env) {
  if (trackingAliasesReady) return;
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS order_tracking_aliases (
       order_id TEXT NOT NULL,
       tenant_id TEXT NOT NULL,
       tracking_normalized TEXT NOT NULL,
       source TEXT,
       PRIMARY KEY (order_id, tracking_normalized)
     )`
  ).run();
  try {
    await env.DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_alias_tracking ON order_tracking_aliases(tenant_id, tracking_normalized)`
    ).run();
  } catch (e) {}
  trackingAliasesReady = true;
}
async function saveOrderAliases(env, tenantId, orderId, codes, source) {
  await ensureTrackingAliases(env);
  const stmts = [];
  for (const code of codes || []) {
    if (!code) continue;
    stmts.push(
      env.DB.prepare(
        `INSERT INTO order_tracking_aliases (order_id, tenant_id, tracking_normalized, source)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(order_id, tracking_normalized) DO NOTHING`
      ).bind(orderId, tenantId, code, source || "import")
    );
  }
  for (let i = 0; i < stmts.length; i += 40) {
    const slice = stmts.slice(i, i + 40);
    if (slice.length) await env.DB.batch(slice);
  }
}
async function ordersByCodes(env, tenantId, codes) {
  const map = {};
  const list = (codes || []).filter(Boolean);
  await ensureTrackingAliases(env);
  for (let i = 0; i < list.length; i += 60) {
    const chunk = list.slice(i, i + 60);
    const ph = chunk.map(() => "?").join(",");
    const { results: direct } = await env.DB.prepare(
      `SELECT id, tracking, status, imported_at FROM orders WHERE tenant_id = ? AND tracking IN (${ph})`
    ).bind(tenantId, ...chunk).all();
    for (const row of direct || []) {
      const key = normalizeTracking(row.tracking);
      if (key && !map[key]) map[key] = row;
    }
    const { results: aliased } = await env.DB.prepare(
      `SELECT o.id, o.tracking, o.status, o.imported_at, a.tracking_normalized AS code
       FROM order_tracking_aliases a
       JOIN orders o ON o.id = a.order_id AND o.tenant_id = a.tenant_id
       WHERE a.tenant_id = ? AND a.tracking_normalized IN (${ph})`
    ).bind(tenantId, ...chunk).all();
    for (const row of aliased || []) {
      if (row.code && !map[row.code]) map[row.code] = row;
    }
  }
  return map;
}
async function attachAliases(orders, tenant, env) {
  await ensureTrackingAliases(env);
  const ids = (orders || []).map((o) => o.id).filter(Boolean);
  const byOrder = {};
  for (let i = 0; i < ids.length; i += 60) {
    const chunk = ids.slice(i, i + 60);
    const ph = chunk.map(() => "?").join(",");
    const { results } = await env.DB.prepare(
      `SELECT order_id, tracking_normalized FROM order_tracking_aliases
       WHERE tenant_id = ? AND order_id IN (${ph})`
    ).bind(tenant.id, ...chunk).all();
    for (const row of results || []) {
      if (!byOrder[row.order_id]) byOrder[row.order_id] = [];
      if (byOrder[row.order_id].indexOf(row.tracking_normalized) < 0) byOrder[row.order_id].push(row.tracking_normalized);
    }
  }
  return (orders || []).map((o) => ({ ...o, track_aliases: byOrder[o.id] || [] }));
}

async function ensureOrderLabels(env) {
  if (orderLabelsReady) return;
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS order_labels (
       order_id TEXT PRIMARY KEY,
       tenant_id TEXT NOT NULL,
       pdf TEXT NOT NULL,
       updated_at TEXT
     )`
  ).run();
  orderLabelsReady = true;
}

function cleanLabelPdf(raw) {
  var s = String(raw || "").trim();
  var comma = s.indexOf(",");
  if (/^data:/i.test(s) && comma >= 0) s = s.slice(comma + 1);
  s = s.replace(/\s+/g, "");
  if (s.length < 80 || s.length > 1200000) return "";
  if (!/^[A-Za-z0-9+/=]+$/.test(s)) return "";
  return s;
}

async function saveOrderLabel(env, tenantId, orderId, pdf) {
  await ensureOrderLabels(env);
  await env.DB.prepare(
    `INSERT INTO order_labels (order_id, tenant_id, pdf, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(order_id) DO UPDATE SET pdf = excluded.pdf, updated_at = excluded.updated_at, tenant_id = excluded.tenant_id`
  ).bind(orderId, tenantId, pdf, new Date().toISOString()).run();
}

async function getOrderLabel(tenant, orderId, env) {
  await ensureOrderLabels(env);
  const row = await env.DB.prepare(
    `SELECT pdf FROM order_labels WHERE order_id = ? AND tenant_id = ?`
  ).bind(orderId, tenant.id).first();
  if (!row) return err("No label PDF on this order", 404);
  return json({ pdf: row.pdf });
}

async function putOrderLabel(request, tenant, orderId, env) {
  const own = await env.DB.prepare(
    `SELECT id FROM orders WHERE id = ? AND tenant_id = ?`
  ).bind(orderId, tenant.id).first();
  if (!own) return err("Order not found", 404);
  const b = await request.json().catch(() => ({}));
  const pdf = cleanLabelPdf(b.pdf || b.labelPdf || b.label_pdf);
  if (!pdf) return err("A label PDF is required");
  await saveOrderLabel(env, tenant.id, orderId, pdf);
  return json({ ok: true, hasLabel: true });
}

function isExternalPayload(o) {
  if (!o || typeof o !== "object") return false;
  if (String(o.externalId || o.external_id || "").trim()) return true;
  const src = String(o.source || "").trim().toLowerCase();
  return !!src && src !== "label";
}

function externalOrderError(o, i) {
  if (!o || typeof o !== "object") return `orders[${i}] is not an object`;
  const tracking = String(o.tracking || "").trim();
  const externalId = String(o.externalId || o.external_id || "").trim();
  if (isExternalPayload(o)) {
    if (!externalId && !tracking) return `orders[${i}] needs externalId or a tracking number`;
    return "";
  }
  if (!tracking) return `orders[${i}] tracking is required`;
  return "";
}

async function saveAliasBatch(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const items = Array.isArray(b.items) ? b.items.slice(0, 300) : [];
  let saved = 0;
  for (const item of items) {
    const codes = aliasCodesFromOrder(item);
    if (!codes.length) continue;
    let id = item.id || item.apiId || "";
    if (!id) {
      const known = await ordersByCodes(env, tenant.id, codes);
      const hit = known[normalizeTracking(item.tracking)] || codes.map((c) => known[c]).find(Boolean);
      if (hit) id = hit.id;
    }
    if (!id) continue;
    await saveOrderAliases(env, tenant.id, id, codes, item.source || "import");
    saved++;
  }
  return json({ saved });
}

async function getOrderStatus(request, tenant, env) {
  await ensureOrderDayIndex(env);
  const day = new URL(request.url).searchParams.get("day") || "";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return err("day is required");
  const { results } = await env.DB.prepare(
    `SELECT tracking, status, packed_by, completed_at
     FROM orders
     WHERE tenant_id = ? AND imported_at >= ? AND imported_at < date(?, '+1 day')
       AND status IN ('done', 'oos')
     LIMIT 2000`
  )
    .bind(tenant.id, day, day)
    .all();
  return json({ orders: results || [] });
}

async function getOrders(request, tenant, env, ctx) {
  await ensureOrderDayIndex(env);
  const repair = Promise.all([
    backfillUpsCountrySuffix(env, tenant.id).catch(() => 0),
    backfillFinishedProofs(env, tenant.id).catch(() => 0),
  ]);
  if (ctx && ctx.waitUntil) ctx.waitUntil(repair);
  else await repair;
  const trackingNormalized = 0;
  const url = new URL(request.url);
  const day = url.searchParams.get("day") || "";
  let orderSql = `SELECT * FROM orders WHERE tenant_id = ?`;
  const params = [tenant.id];
  if (/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    const next = shiftISODate(day, 1);
    const prev = shiftISODate(day, -1);
    orderSql += ` AND (
      (imported_at >= ? AND imported_at < ?)
      OR (
        imported_at >= ? AND imported_at < ?
        AND lower(coalesce(status, 'pending')) NOT IN ('done', 'oos')
      )
      OR (
        coalesce(source, 'label') != 'label'
        AND lower(coalesce(status, 'pending')) NOT IN ('done', 'oos')
      )
    )`;
    params.push(day, next, prev, day);
  } else {
    orderSql += ` AND (
      imported_at >= date('now', '-1 day')
      OR (
        imported_at >= date('now', '-2 day')
        AND lower(coalesce(status, 'pending')) NOT IN ('done', 'oos')
      )
    )`;
  }
  orderSql += ` ORDER BY imported_at DESC LIMIT 2000`;
  const { results: orders } = await env.DB.prepare(orderSql).bind(...params).all();
  if (!orders.length) return json({ orders: [], trackingNormalized: trackingNormalized || 0 });

  let skuSql = `SELECT s.order_id, s.sku, s.qty
     FROM order_skus s
     INNER JOIN orders o ON o.id = s.order_id AND o.tenant_id = s.tenant_id
     WHERE s.tenant_id = ?`;
  const skuParams = [tenant.id];
  if (/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    skuSql += ` AND (
      (o.imported_at >= ? AND o.imported_at < ?)
      OR (
        coalesce(o.source, 'label') != 'label'
        AND lower(coalesce(o.status, 'pending')) NOT IN ('done', 'oos')
      )
    )`;
    skuParams.push(shiftISODate(day, -1), shiftISODate(day, 1));
  } else {
    skuSql += ` AND o.imported_at >= date('now', '-2 day')`;
  }
  const { results: skus } = await env.DB.prepare(skuSql).bind(...skuParams).all();
  const skuMap = {};
  for (const s of skus) {
    if (!skuMap[s.order_id]) skuMap[s.order_id] = [];
    skuMap[s.order_id].push({ sku: s.sku, qty: s.qty });
  }
  await ensureOrderLabels(env);
  const { results: labelRows } = await env.DB.prepare(
    `SELECT order_id FROM order_labels WHERE tenant_id = ?`
  ).bind(tenant.id).all();
  const hasLabel = {};
  for (const row of labelRows || []) hasLabel[row.order_id] = 1;
  const withAliases = await attachAliases(orders, tenant, env);
  return json({
    trackingNormalized: trackingNormalized || 0,
    orders: withAliases.map((o) => ({ ...o, skus: skuMap[o.id] || [], has_label: hasLabel[o.id] ? 1 : 0 })),
  });
}

async function createOrders(request, tenant, env) {
  await ensureExternalOrderColumns(env);
  await backfillUpsCountrySuffix(env, tenant.id);
  const b = await request.json().catch(() => ({}));
  if (!Array.isArray(b.orders) || !b.orders.length)
    return err("orders array required");

  const problems = [];
  b.orders.forEach((o, i) => {
    const msg = externalOrderError(o, i);
    if (msg) problems.push(msg);
  });
  if (problems.length) return err(problems.join("; "));

  const labelOrders = b.orders.filter((o) => !isExternalPayload(o));
  const externalOrders = b.orders.filter((o) => isExternalPayload(o));
  let inserted = 0;
  let skippedDuplicates = 0;
  const insertedOrders = [];
  const duplicates = [];

  const CHUNK = 50;
  for (let i = 0; i < labelOrders.length; i += CHUNK) {
    const chunk = labelOrders.slice(i, i + CHUNK);
    const trackings = chunk.map((o) => String(o.tracking).trim());
    const placeholders = trackings.map(() => "?").join(",");
    const { results: existingRows } = await env.DB.prepare(
      `SELECT id, tracking, status, imported_at FROM orders WHERE tenant_id = ? AND tracking IN (${placeholders})`
    )
      .bind(tenant.id, ...trackings)
      .all();
    const existingByTracking = {};
    for (const row of existingRows) existingByTracking[row.tracking] = row;

    const statements = [];
    const aliasJobs = [];
    for (const o of chunk) {
      const rawTracking = String(o.tracking || "").trim();
      const tracking = preferredUpsStored(rawTracking);
      const key = upsMatchKey(rawTracking);
      const codes = upsLookupCodes(rawTracking).concat(aliasCodesFromOrder({ ...o, tracking }));
      const known = await ordersByCodes(env, tenant.id, codes.length ? codes : [tracking]);
      const seen = new Set();
      let twin = null;
      let twinCount = 0;
      Object.keys(known).forEach((code) => {
        const row = known[code];
        if (!row || !row.id || seen.has(row.id)) return;
        seen.add(row.id);
        if (key && upsMatchKey(row.tracking) === key) {
          twin = row;
          twinCount++;
        }
      });
      if (twinCount > 1) {
        skippedDuplicates++;
        duplicates.push(twin);
        continue;
      }
      let existing = twinCount === 1 ? twin : null;
      if (!existing) {
        for (const code of upsIdentityCodes(rawTracking)) {
          if (known[code]) { existing = known[code]; break; }
        }
      }
      if (existing) {
        skippedDuplicates++;
        duplicates.push(existing);
        if (existing.id) {
          const preferred = tracking;
          const sameKey = twinCount === 1 && upsMatchKey(existing.tracking) === key;
          if (sameKey && preferred && String(existing.tracking || "").toUpperCase() !== preferred) {
            const clash = await env.DB.prepare(
              `SELECT id FROM orders WHERE tenant_id = ? AND upper(tracking) = ? AND id != ?`
            ).bind(tenant.id, preferred, existing.id).first();
            if (!clash) {
              await env.DB.prepare(
                `UPDATE orders SET tracking = ? WHERE id = ? AND tenant_id = ?`
              ).bind(preferred, existing.id, tenant.id).run();
            }
          }
          aliasJobs.push({
            id: existing.id,
            codes: aliasCodesFromOrder({
              tracking: preferred,
              trackAliases: [].concat(o.trackAliases || [], o.track_aliases || [], [rawTracking, existing.tracking]),
            }),
            source: "normalize",
          });
        }
        continue;
      }
      const id = uuid();
      const importDay = /^\d{4}-\d{2}-\d{2}$/.test(o.importedOn || "")
        ? o.importedOn
        : (/^\d{4}-\d{2}-\d{2}$/.test(o.labelDate || "") ? o.labelDate : "");
      const importedAt = importDay ? importDay + " 12:00:00" : null;
      if (importedAt) {
        statements.push(
          env.DB.prepare(
            `INSERT INTO orders (id, tenant_id, tracking, carrier, shelf, status, imported_at, source)
             VALUES (?, ?, ?, ?, ?, 'pending', ?, 'label')`
          ).bind(id, tenant.id, tracking, o.carrier || "Unknown", o.shelf || null, importedAt)
        );
      } else {
        statements.push(
          env.DB.prepare(
            `INSERT INTO orders (id, tenant_id, tracking, carrier, shelf, status, source)
             VALUES (?, ?, ?, ?, ?, 'pending', 'label')`
          ).bind(id, tenant.id, tracking, o.carrier || "Unknown", o.shelf || null)
        );
      }
      if (o.skus && o.skus.length) {
        for (const s of o.skus) {
          if (!s || !s.sku) continue;
          statements.push(
            env.DB.prepare(
              `INSERT INTO order_skus (id, tenant_id, order_id, sku, qty)
               VALUES (?, ?, ?, ?, ?)`
            ).bind(uuid(), tenant.id, id, String(s.sku), s.qty || 1)
          );
        }
      }
      insertedOrders.push({ id, tracking, carrier: o.carrier || "Unknown" });
      inserted++;
      aliasJobs.push({ id, codes, source: "import" });
    }
    if (statements.length) await env.DB.batch(statements);
    for (const job of aliasJobs) await saveOrderAliases(env, tenant.id, job.id, job.codes, job.source);
  }

  for (const o of externalOrders) {
    const externalId = String(o.externalId || o.external_id || "").trim();
    const tracking = String(o.tracking || "").trim();
    let existing = null;
    if (externalId) {
      existing = await env.DB.prepare(
        `SELECT id, tracking, status, imported_at, external_id FROM orders WHERE tenant_id = ? AND external_id = ?`
      ).bind(tenant.id, externalId).first();
    } else if (tracking) {
      existing = await env.DB.prepare(
        `SELECT id, tracking, status, imported_at, external_id FROM orders WHERE tenant_id = ? AND tracking = ?`
      ).bind(tenant.id, tracking).first();
    }
    if (existing) {
      const latePdf = cleanLabelPdf(o.labelPdf || o.label_pdf);
      if (latePdf && existing.id) await saveOrderLabel(env, tenant.id, existing.id, latePdf);
      skippedDuplicates++;
      duplicates.push(existing);
      continue;
    }
    const id = uuid();
    const cents = o.orderTotalCents != null ? o.orderTotalCents : o.order_total_cents;
    const total = cents == null || cents === "" || Number.isNaN(Number(cents)) ? null : Math.round(Number(cents));
    const storedTracking = tracking || ("ext:" + externalId);
    try {
      await env.DB.prepare(
        `INSERT INTO orders (
           id, tenant_id, tracking, carrier, shelf, status, source,
           buyer_name, buyer_email, ship_address, ship_city, ship_state, ship_zip,
           order_total_cents, external_id, paid_at, currency, external_order_number, note
         ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        id, tenant.id, storedTracking, o.carrier || "", o.shelf || null,
        String(o.source || "website").slice(0, 40),
        o.buyerName || o.buyer_name || null,
        o.buyerEmail || o.buyer_email || null,
        o.shipAddress || o.ship_address || null,
        o.shipCity || o.ship_city || null,
        o.shipState || o.ship_state || null,
        o.shipZip || o.ship_zip || null,
        total,
        externalId || null,
        o.paidAt || o.paid_at || null,
        String(o.currency || "USD").slice(0, 8),
        o.externalOrderNumber || o.external_order_number || null,
        o.note || null
      ).run();
    } catch (e) {
      return err("Could not save website order " + (externalId || tracking) + ": " + (e && e.message ? e.message : "database rejected the row"));
    }
    if (o.skus && o.skus.length) {
      const skuStmts = [];
      for (const s of o.skus) {
        if (!s || !s.sku) continue;
        skuStmts.push(
          env.DB.prepare(
            `INSERT INTO order_skus (id, tenant_id, order_id, sku, qty) VALUES (?, ?, ?, ?, ?)`
          ).bind(uuid(), tenant.id, id, String(s.sku), s.qty || 1)
        );
      }
      if (skuStmts.length) await env.DB.batch(skuStmts);
    }
    const freshPdf = cleanLabelPdf(o.labelPdf || o.label_pdf);
    if (freshPdf) await saveOrderLabel(env, tenant.id, id, freshPdf);
    insertedOrders.push({ id, tracking: storedTracking, carrier: o.carrier || "", externalId });
    inserted++;
  }

  if (insertedOrders.length) {
    fireWebhookEvent(tenant.id, "order.created", { orders: insertedOrders }, env).catch(() => {});
  }
  if (!inserted && !skippedDuplicates) {
    return err("No order was saved and none was a duplicate. Nothing was dropped silently.");
  }
  return json({ inserted, skippedDuplicates, duplicates }, 201);
}

async function createExternalTestOrder(tenant, env) {
  const externalId = "test-" + uuid();
  const fake = {
    orders: [{
      source: "test",
      externalId,
      externalOrderNumber: "TEST",
      buyerName: "Test Buyer",
      buyerEmail: "test@example.com",
      shipAddress: "123 Test St",
      shipCity: "Plano",
      shipState: "TX",
      shipZip: "75074",
      orderTotalCents: 100,
      currency: "USD",
      paidAt: new Date().toISOString(),
      note: "TEST — safe to delete",
      skus: [{ sku: "TEST-SKU", qty: 1 }],
    }],
  };
  const request = new Request("https://warehub.local/api/orders", {
    method: "POST",
    body: JSON.stringify(fake),
  });
  return createOrders(request, tenant, env);
}

async function closeImportDay(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const day = String(b.day || "");
  const clientToday = String(b.today || "");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return err("day is required");
  if (/^\d{4}-\d{2}-\d{2}$/.test(clientToday) && day >= clientToday) {
    return err("Only a finished import day can be closed");
  }
  const { results } = await env.DB.prepare(
    `SELECT id, tracking, carrier, status, packed_by, completed_at FROM orders
     WHERE tenant_id = ? AND date(imported_at) = ?
       AND (source IS NULL OR source = '' OR source = 'label')`
  ).bind(tenant.id, day).all();
  const rows = results || [];
  if (!rows.length) return json({ updated: 0, proofs: 0, day });
  await ensurePackProofTable(env);
  const packedAt = day + "T23:00:00.000Z";
  const statements = [];
  let updated = 0;
  for (const row of rows) {
    if (row.status === "pending") {
      updated++;
      const who = (await packerName(env, tenant.id, row.packed_by)) || ("batch " + day);
      statements.push(
        env.DB.prepare(
          `UPDATE orders SET status = 'done', completed_at = ?, packed_by = COALESCE(packed_by, ?)
           WHERE id = ? AND tenant_id = ? AND status = 'pending'`
        ).bind(row.completed_at || packedAt, who, row.id, tenant.id)
      );
    }
  }
  for (let i = 0; i < statements.length; i += 40) {
    await env.DB.batch(statements.slice(i, i + 40));
  }
  let proofs = 0;
  for (const row of rows) {
    const when = row.completed_at || (row.status === "pending" ? packedAt : "");
    const who = await packerName(env, tenant.id, row.packed_by);
    if (await rememberFinishedProof(env, tenant.id, {
      tracking: row.tracking,
      carrier: row.carrier,
      packed_by: who || (row.status === "pending" ? "batch " + day : ""),
      completed_at: when,
    }, "")) proofs++;
  }
  return json({ updated, proofs, day });
}

async function updateOrder(request, tenant, orderId, env) {
  const b = await request.json().catch(() => ({}));
  const aliasList = b.trackAliases || b.track_aliases;
  if (Array.isArray(aliasList)) {
    const own = await env.DB.prepare(
      `SELECT id, tracking FROM orders WHERE id = ? AND tenant_id = ?`
    ).bind(orderId, tenant.id).first();
    if (!own) return err("Order not found", 404);
    await saveOrderAliases(env, tenant.id, orderId, aliasCodesFromOrder({ tracking: own.tracking, trackAliases: aliasList }), "scan-learned");
  }
  const allowed = [
    "status",
    "assigned_to",
    "packed_by",
    "completed_at",
    "shelf",
    "tracking",
    "carrier",
  ];
  const fields = [],
    values = [];
  for (const key of allowed) {
    if (key in b) {
      fields.push(`${key} = ?`);
      values.push(b[key]);
    }
  }
  if (!fields.length) {
    if (Array.isArray(aliasList)) return json({ ok: true });
    return err("Nothing to update");
  }
  values.push(orderId, tenant.id);
  await env.DB.prepare(
    `UPDATE orders SET ${fields.join(", ")} WHERE id = ? AND tenant_id = ?`
  )
    .bind(...values)
    .run();

  if (b.status === "done") {
    const order = await env.DB.prepare(
      `SELECT id, tracking, carrier, packed_by, completed_at FROM orders WHERE id = ? AND tenant_id = ?`
    )
      .bind(orderId, tenant.id)
      .first();
    if (order) {
      const skus = await env.DB.prepare(
        `SELECT sku FROM order_skus WHERE tenant_id = ? AND order_id = ?`
      ).bind(tenant.id, order.id).all();
      const sku = (skus.results || []).map((s) => s.sku).filter(Boolean).join(", ");
      await rememberFinishedProof(env, tenant.id, order, sku);
      fireWebhookEvent(tenant.id, "order.completed", order, env).catch(() => {});
    }
  }

  return json({ ok: true });
}

// ══════════════════════════════════════════════════════════════════
//  API v1 — third-party integration endpoints (API key auth)
// ══════════════════════════════════════════════════════════════════

async function v1GetOrders(request, tenant, env) {
  await ensureExternalOrderColumns(env);
  const url = new URL(request.url);
  const since = url.searchParams.get("since"); // ISO timestamp, optional
  const status = url.searchParams.get("status"); // 'pending' | 'done', optional

  let query = `SELECT * FROM orders WHERE tenant_id = ?`;
  const params = [tenant.id];
  if (since) {
    query += ` AND imported_at >= ?`;
    params.push(since);
  }
  if (status) {
    query += ` AND status = ?`;
    params.push(status);
  }
  query += ` ORDER BY imported_at DESC LIMIT 500`;

  const { results: orders } = await env.DB.prepare(query).bind(...params).all();
  if (!orders.length) return json({ orders: [] });
  let skuSql = `SELECT s.order_id, s.sku, s.qty
     FROM order_skus s
     INNER JOIN orders o ON o.id = s.order_id AND o.tenant_id = s.tenant_id
     WHERE s.tenant_id = ?`;
  const skuParams = [tenant.id];
  if (since) { skuSql += ` AND o.imported_at >= ?`; skuParams.push(since); }
  if (status) { skuSql += ` AND o.status = ?`; skuParams.push(status); }
  const { results: skus } = await env.DB.prepare(skuSql).bind(...skuParams).all();
  const skuMap = {};
  for (const s of skus) {
    if (!skuMap[s.order_id]) skuMap[s.order_id] = [];
    skuMap[s.order_id].push({ sku: s.sku, qty: s.qty });
  }
  await ensureOrderLabels(env);
  const { results: labelRows } = await env.DB.prepare(
    `SELECT order_id FROM order_labels WHERE tenant_id = ?`
  ).bind(tenant.id).all();
  const hasLabel = {};
  for (const row of labelRows || []) hasLabel[row.order_id] = 1;
  return json({
    orders: orders.map((o) => ({ ...o, skus: skuMap[o.id] || [], has_label: hasLabel[o.id] ? 1 : 0 })),
  });
}

async function v1CreateOrders(request, tenant, env) {
  // Same shape/behavior as the browser-facing create — an ERP pushing new
  // orders in should look identical to importing a carrier PDF.
  return createOrders(request, tenant, env);
}

async function v1UpdateOrder(request, tenant, orderId, env) {
  return updateOrder(request, tenant, orderId, env);
}

async function deleteOrder(tenant, orderId, env) {
  if (!orderId) return err("id is required");
  await env.DB.prepare(`DELETE FROM order_skus WHERE order_id = ? AND tenant_id = ?`)
    .bind(orderId, tenant.id)
    .run();
  try {
    await ensureOrderLabels(env);
    await env.DB.prepare(`DELETE FROM order_labels WHERE order_id = ? AND tenant_id = ?`)
      .bind(orderId, tenant.id)
      .run();
  } catch (e) {}
  const result = await env.DB.prepare(`DELETE FROM orders WHERE id = ? AND tenant_id = ?`)
    .bind(orderId, tenant.id)
    .run();
  const changes = result && result.meta ? Number(result.meta.changes || 0) : 0;
  if (!changes) return err("That order was not found", 404);
  return json({ ok: true });
}

async function clearOrders(tenant, env) {
  await env.DB.prepare(`DELETE FROM order_skus WHERE tenant_id = ?`)
    .bind(tenant.id)
    .run();
  await env.DB.prepare(`DELETE FROM orders WHERE tenant_id = ?`)
    .bind(tenant.id)
    .run();
  return json({ ok: true });
}

// ── Vehicle trips ─────────────────────────────────────────────────

async function getTrips(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM vehicle_trips WHERE tenant_id = ?
     ORDER BY trip_date DESC, created_at DESC`
  )
    .bind(tenant.id)
    .all();
  return json({ trips: results });
}

async function createTrip(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO vehicle_trips
       (id, tenant_id, driver, destination, depart_time, return_time,
        odo_start, odo_end, miles, notes, trip_date)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      b.driver || "",
      b.destination || "",
      b.depart_time || null,
      b.return_time || null,
      b.odo_start || null,
      b.odo_end || null,
      b.miles || null,
      b.notes || null,
      b.trip_date || new Date().toISOString().slice(0, 10)
    )
    .run();
  return json({ id }, 201);
}

async function ensureTrash(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS deleted_items (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      source TEXT NOT NULL,
      record_id TEXT,
      label TEXT,
      payload TEXT NOT NULL,
      deleted_at INTEGER DEFAULT (unixepoch())
    )`
  ).run();
}

async function stashDeleted(env, tenant, source, recordId, payload, label) {
  await ensureTrash(env);
  await env.DB.prepare(
    `INSERT INTO deleted_items (id, tenant_id, source, record_id, label, payload)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(
      uuid(),
      tenant.id,
      source,
      recordId || "",
      (label || "").slice(0, 180),
      JSON.stringify(payload || {})
    )
    .run();
}

async function listTrash(request, tenant, env) {
  await ensureTrash(env);
  const source = new URL(request.url).searchParams.get("source") || "";
  const stmt = source
    ? env.DB.prepare(
        `SELECT id, source, record_id, label, payload, deleted_at
         FROM deleted_items WHERE tenant_id = ? AND source = ?
         ORDER BY deleted_at DESC LIMIT 500`
      ).bind(tenant.id, source)
    : env.DB.prepare(
        `SELECT id, source, record_id, label, payload, deleted_at
         FROM deleted_items WHERE tenant_id = ?
         ORDER BY deleted_at DESC LIMIT 500`
      ).bind(tenant.id);
  const { results } = await stmt.all();
  return json({
    items: (results || []).map((row) => {
      let record = {};
      try { record = JSON.parse(row.payload || "{}"); } catch (e) {}
      return {
        id: row.id,
        source: row.source,
        record_id: row.record_id,
        label: row.label,
        deleted_at: row.deleted_at,
        record,
      };
    }),
  });
}

async function purgeTrash(tenant, id, env) {
  await ensureTrash(env);
  await env.DB.prepare(`DELETE FROM deleted_items WHERE id = ? AND tenant_id = ?`)
    .bind(id, tenant.id)
    .run();
  return json({ ok: true });
}

async function restoreTrash(tenant, id, env) {
  await ensureTrash(env);
  const row = await env.DB.prepare(
    `SELECT * FROM deleted_items WHERE id = ? AND tenant_id = ?`
  )
    .bind(id, tenant.id)
    .first();
  if (!row) return err("Not in the recover bin", 404);
  let payload = {};
  try { payload = JSON.parse(row.payload || "{}"); } catch (e) {}
  const newId = uuid();

  if (row.source === "fba") {
    let batchId = payload.batch_id || null;
    if (batchId) {
      const batch = await env.DB.prepare(
        `SELECT id FROM fba_batches WHERE id = ? AND tenant_id = ?`
      )
        .bind(batchId, tenant.id)
        .first();
      if (!batch) batchId = null;
    }
    if (!batchId) batchId = await getOrCreateCurrentBatch(tenant, env);
    await env.DB.prepare(
      `INSERT INTO fba_outbound_items
         (id, tenant_id, batch_id, ship_date, shipment_id, fulfillment_center, sku, qty,
          size, weight, carrier, tracking, boxes, submitted_by, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        newId, tenant.id, batchId,
        payload.ship_date || new Date().toISOString().slice(0, 10),
        payload.shipment_id || "",
        payload.fulfillment_center || "",
        payload.sku || "",
        payload.qty || 0,
        payload.size || "",
        payload.weight || null,
        payload.carrier || "",
        payload.tracking || "",
        payload.boxes || null,
        payload.submitted_by || "",
        payload.notes || ""
      )
      .run();
  } else if (row.source === "returns") {
    await env.DB.prepare(
      `INSERT INTO returns
         (id, tenant_id, tracking, carrier, type, condition, sku, qty,
          pile, location, notes, scanned_by, mgr_review, return_date, return_time)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        newId, tenant.id,
        payload.tracking || null,
        payload.carrier || null,
        payload.type || null,
        payload.condition || null,
        payload.sku || null,
        payload.qty || 1,
        payload.pile || null,
        payload.location || null,
        payload.notes || null,
        payload.scanned_by || payload.scannedBy || null,
        payload.mgr_review || payload.mgrReview ? 1 : 0,
        payload.return_date || payload.date || new Date().toISOString().slice(0, 10),
        payload.return_time || payload.time || new Date().toTimeString().slice(0, 8)
      )
      .run();
  } else if (row.source === "vehicle") {
    await env.DB.prepare(
      `INSERT INTO vehicle_trips
         (id, tenant_id, driver, destination, depart_time, return_time,
          odo_start, odo_end, miles, notes, trip_date)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        newId, tenant.id,
        payload.driver || "",
        payload.destination || payload.dest || "",
        payload.depart_time || payload.depart || null,
        payload.return_time || payload.ret || null,
        payload.odo_start || payload.odoStart || null,
        payload.odo_end || payload.odoEnd || null,
        payload.miles || null,
        payload.notes || null,
        payload.trip_date || payload.date || new Date().toISOString().slice(0, 10)
      )
      .run();
  } else if (row.source === "fba-log") {
    const ship = payload.shipment || payload;
    await env.DB.prepare(
      `INSERT INTO fba_shipments
         (id, tenant_id, shipment_id, fulfillment_center, units, boxes, dims, weight,
          carrier, tracking, submitted_by, notes, ship_date)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        newId, tenant.id,
        ship.shipment_id || ship.shipId || "",
        ship.fulfillment_center || ship.fc || "",
        ship.units || null,
        ship.boxes || null,
        ship.dims || null,
        ship.weight || null,
        ship.carrier || "",
        ship.tracking || "",
        ship.submitted_by || ship.by || "",
        ship.notes || "",
        ship.ship_date || ship.date || new Date().toISOString().slice(0, 10)
      )
      .run();
    const skus = payload.skus || ship.skus || [];
    for (const s of skus) {
      await env.DB.prepare(
        `INSERT INTO fba_skus (id, tenant_id, shipment_id, sku, qty) VALUES (?, ?, ?, ?, ?)`
      )
        .bind(uuid(), tenant.id, newId, s.sku || "", s.qty || 0)
        .run();
    }
  } else {
    return err("This recover bin item cannot be restored automatically");
  }

  await env.DB.prepare(`DELETE FROM deleted_items WHERE id = ? AND tenant_id = ?`)
    .bind(id, tenant.id)
    .run();
  return json({ ok: true, id: newId });
}

async function deleteTrip(tenant, tripId, env) {
  const row = await env.DB.prepare(
    `SELECT * FROM vehicle_trips WHERE id = ? AND tenant_id = ?`
  )
    .bind(tripId, tenant.id)
    .first();
  if (row) {
    await stashDeleted(env, tenant, "vehicle", tripId, row, row.destination || row.driver || "Trip");
  }
  await env.DB.prepare(
    `DELETE FROM vehicle_trips WHERE id = ? AND tenant_id = ?`
  )
    .bind(tripId, tenant.id)
    .run();
  return json({ ok: true });
}

// ── Returns ───────────────────────────────────────────────────────


async function ensureReceivingTable(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS receiving_log (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      sku TEXT NOT NULL,
      location TEXT,
      qty INTEGER DEFAULT 1,
      received_date TEXT,
      received_time TEXT,
      scanned_by TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`
  ).run();
}

async function ensurePackProofTable(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS pack_proofs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      tracking TEXT NOT NULL,
      carrier TEXT,
      packer TEXT,
      sku TEXT,
      raw_scan TEXT,
      packed_at TEXT NOT NULL
    )`
  ).run();
}

async function getPackProofs(request, tenant, env) {
  await ensurePackProofTable(env);
  await env.DB.prepare(
    `DELETE FROM pack_proofs WHERE tenant_id = ? AND packed_at < datetime('now', '-45 days')`
  ).bind(tenant.id).run();
  const url = new URL(request.url);
  const tracking = (url.searchParams.get("tracking") || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  let results;
  if (tracking) {
    const codes = upsLookupCodes(tracking);
    if (!codes.length) codes.push(tracking);
    const marks = codes.map(() => "?").join(",");
    results = (await env.DB.prepare(
      `SELECT tracking, carrier, packer, sku, raw_scan, packed_at
       FROM pack_proofs
       WHERE tenant_id = ? AND (
         upper(replace(replace(tracking, '-', ''), ' ', '')) IN (${marks})
         OR upper(replace(replace(ifnull(raw_scan, ''), '-', ''), ' ', '')) IN (${marks})
       )
       ORDER BY packed_at DESC LIMIT 20`
    ).bind(tenant.id, ...codes, ...codes).all()).results;
  } else {
    results = (await env.DB.prepare(
      `SELECT tracking, carrier, packer, sku, raw_scan, packed_at
       FROM pack_proofs WHERE tenant_id = ?
       ORDER BY packed_at DESC LIMIT 5000`
    ).bind(tenant.id).all()).results;
  }
  return json({ proofs: results, days: 45 });
}

async function createPackProof(request, tenant, env) {
  await ensurePackProofTable(env);
  const b = await request.json().catch(() => ({}));
  if (!b.tracking) return err("tracking is required");
  const packedAt = b.packed_at || new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO pack_proofs (id, tenant_id, tracking, carrier, packer, sku, raw_scan, packed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    uuid(),
    tenant.id,
    String(b.tracking).slice(0, 80),
    b.carrier || "",
    b.packer || "",
    b.sku || "",
    b.raw || b.raw_scan || "",
    packedAt
  ).run();
  await env.DB.prepare(
    `DELETE FROM pack_proofs WHERE tenant_id = ? AND packed_at < datetime('now', '-45 days')`
  ).bind(tenant.id).run();
  return json({ ok: true }, 201);
}

async function getReceiving(tenant, env) {
  await ensureReceivingTable(env);
  const { results } = await env.DB.prepare(
    `SELECT * FROM receiving_log WHERE tenant_id = ?
     ORDER BY received_date DESC, received_time DESC`
  )
    .bind(tenant.id)
    .all();
  return json({ receiving: results });
}

async function createReceiving(request, tenant, env) {
  await ensureReceivingTable(env);
  const b = await request.json().catch(() => ({}));
  const rows = Array.isArray(b.entries) ? b.entries : [b];
  const inserted = [];
  for (const row of rows) {
    if (!row || !row.sku) continue;
    const id = uuid();
    await env.DB.prepare(
      `INSERT INTO receiving_log
         (id, tenant_id, sku, location, qty, received_date, received_time, scanned_by)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        id,
        tenant.id,
        row.sku,
        row.location || null,
        row.qty || 1,
        row.received_date || row.date || new Date().toISOString().slice(0, 10),
        row.received_time || row.time || new Date().toTimeString().slice(0, 8),
        row.scanned_by || row.by || null
      )
      .run();
    inserted.push({ id, sku: row.sku });
  }
  return json({ ok: true, inserted }, 201);
}

async function getReturns(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM returns WHERE tenant_id = ?
     ORDER BY return_date DESC, return_time DESC`
  )
    .bind(tenant.id)
    .all();
  return json({ returns: results });
}

async function createReturn(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO returns
       (id, tenant_id, tracking, carrier, type, condition, sku, qty,
        pile, location, notes, scanned_by, mgr_review, return_date, return_time)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      b.tracking || null,
      b.carrier || null,
      b.type || null,
      b.condition || null,
      b.sku || null,
      b.qty || 1,
      b.pile || null,
      b.location || null,
      b.notes || null,
      b.scanned_by || null,
      b.mgr_review ? 1 : 0,
      b.return_date || new Date().toISOString().slice(0, 10),
      b.return_time || new Date().toTimeString().slice(0, 8)
    )
    .run();
  return json({ id }, 201);
}

async function deleteReturn(tenant, returnId, env) {
  const row = await env.DB.prepare(
    `SELECT * FROM returns WHERE id = ? AND tenant_id = ?`
  )
    .bind(returnId, tenant.id)
    .first();
  if (row) {
    await stashDeleted(env, tenant, "returns", returnId, row, row.tracking || row.sku || "Return");
  }
  await env.DB.prepare(`DELETE FROM returns WHERE id = ? AND tenant_id = ?`)
    .bind(returnId, tenant.id)
    .run();
  return json({ ok: true });
}

// ── FBA ───────────────────────────────────────────────────────────

async function platformOwner(auth, env) {
  const allow = String(env.NOTIFY_EMAIL || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const email = String(auth.userEmail || "").trim().toLowerCase();
  const live = await clerkPrimaryEmail(auth.clerkUserId, env);
  const who = live || email;
  if (!who) return false;
  if (who.endsWith("@wareplatform.com")) return true;
  return allow.indexOf(who) >= 0 || allow.indexOf(email) >= 0;
}

async function listOwnerMail(auth, env) {
  if (!(await platformOwner(auth, env))) return err("Not available", 403);
  const { results } = await env.DB.prepare(
    `SELECT u.email, u.name, t.name AS company, t.plan
     FROM users u JOIN tenants t ON t.id = u.tenant_id
     WHERE u.role = 'owner' AND t.plan != 'suspended'
     ORDER BY t.created_at DESC`
  ).all();
  return json({ from: env.MAIL_FROM || "Warehub <hello@wareplatform.com>", accounts: results });
}

async function sendOwnerMail(request, auth, env) {
  if (!(await platformOwner(auth, env))) return err("Not available", 403);
  const key = env.RESEND_API_KEY;
  if (!key) return err("Resend is not configured");
  const b = await request.json().catch(() => ({}));
  const subject = String(b.subject || "").trim().slice(0, 140);
  const text = String(b.text || "").trim().slice(0, 8000);
  const wanted = (Array.isArray(b.emails) ? b.emails : [])
    .map((e) => String(e || "").trim().toLowerCase())
    .filter(Boolean);
  if (!subject || !text) return err("Subject and message are required");
  if (!wanted.length) return err("Pick at least one account");
  if (wanted.length > 30) return err("Send 30 at a time");
  const { results } = await env.DB.prepare(
    `SELECT lower(email) AS email, name FROM users WHERE role = 'owner'`
  ).all();
  const known = new Map(results.map((r) => [r.email, r.name]));
  const sendTo = wanted.filter((e) => known.has(e));
  if (!sendTo.length) return err("Those addresses are not Warehub accounts");
  const from = env.MAIL_FROM || "Warehub <hello@wareplatform.com>";
  const reply = String(env.NOTIFY_EMAIL || "").trim();
  let sent = 0;
  let failed = "";
  for (const email of sendTo) {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + key, "Content-Type": "application/json" },
      body: JSON.stringify({
        from,
        to: [email],
        subject,
        text: "Hi " + (known.get(email) || "there") + ",\n\n" + text + "\n\nWarehub\nhello@wareplatform.com\n",
        reply_to: reply || undefined,
      }),
    });
    if (resp.ok) sent++;
    else if (!failed) failed = await resp.text();
  }
  if (!sent) return err(failed || "Resend rejected the send. Verify wareplatform.com in Resend and set MAIL_FROM to Warehub <hello@wareplatform.com>.");
  return json({ ok: true, sent, failed: failed || null });
}

async function getFBA(tenant, env) {
  const { results: shipments } = await env.DB.prepare(
    `SELECT * FROM fba_shipments WHERE tenant_id = ? ORDER BY ship_date DESC`
  )
    .bind(tenant.id)
    .all();
  const { results: skus } = await env.DB.prepare(
    `SELECT * FROM fba_skus WHERE tenant_id = ?`
  )
    .bind(tenant.id)
    .all();
  const skuMap = {};
  for (const s of skus) {
    if (!skuMap[s.shipment_id]) skuMap[s.shipment_id] = [];
    skuMap[s.shipment_id].push({ sku: s.sku, qty: s.qty });
  }
  return json({
    shipments: shipments.map((s) => ({ ...s, skus: skuMap[s.id] || [] })),
  });
}

async function createFBA(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO fba_shipments
       (id, tenant_id, shipment_id, fulfillment_center, units, boxes,
        dims, weight, carrier, tracking, submitted_by, notes, ship_date)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      b.shipment_id || "",
      b.fulfillment_center || null,
      b.units || null,
      b.boxes || null,
      b.dims || null,
      b.weight || null,
      b.carrier || null,
      b.tracking || null,
      b.submitted_by || null,
      b.notes || null,
      b.ship_date || new Date().toISOString().slice(0, 10)
    )
    .run();
  if (b.skus && b.skus.length) {
    for (const s of b.skus) {
      await env.DB.prepare(
        `INSERT INTO fba_skus (id, tenant_id, shipment_id, sku, qty)
         VALUES (?, ?, ?, ?, ?)`
      )
        .bind(uuid(), tenant.id, id, s.sku, s.qty || 0)
        .run();
    }
  }
  return json({ id }, 201);
}

async function deleteFBA(tenant, fbaId, env) {
  const shipment = await env.DB.prepare(
    `SELECT * FROM fba_shipments WHERE id = ? AND tenant_id = ?`
  )
    .bind(fbaId, tenant.id)
    .first();
  const { results: skus } = await env.DB.prepare(
    `SELECT sku, qty FROM fba_skus WHERE shipment_id = ? AND tenant_id = ?`
  )
    .bind(fbaId, tenant.id)
    .all();
  if (shipment) {
    await stashDeleted(
      env, tenant, "fba-log", fbaId,
      { shipment, skus: skus || [] },
      shipment.shipment_id || "FBA shipment"
    );
  }
  await env.DB.prepare(`DELETE FROM fba_skus WHERE shipment_id = ? AND tenant_id = ?`)
    .bind(fbaId, tenant.id)
    .run();
  await env.DB.prepare(
    `DELETE FROM fba_shipments WHERE id = ? AND tenant_id = ?`
  )
    .bind(fbaId, tenant.id)
    .run();
  return json({ ok: true });
}

// ── FBA Outbound grid (flat, spreadsheet-style row entry) ──────────

// Returns the tenant's most-recently-created batch, auto-creating a first
// one ("Batch 1") if none exists yet — so old pre-batching data and brand
// new tenants both always have somewhere for new rows to land.
async function getOrCreateCurrentBatch(tenant, env) {
  const existing = await env.DB.prepare(
    `SELECT id FROM fba_batches WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 1`
  )
    .bind(tenant.id)
    .first();
  if (existing) return existing.id;

  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO fba_batches (id, tenant_id, label) VALUES (?, ?, 'Batch 1')`
  )
    .bind(id, tenant.id)
    .run();
  return id;
}

async function getFbaBatches(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT b.id, b.label, b.created_at,
            (SELECT COUNT(*) FROM fba_outbound_items i WHERE i.batch_id = b.id) as item_count
     FROM fba_batches b
     WHERE b.tenant_id = ?
     ORDER BY b.created_at DESC`
  )
    .bind(tenant.id)
    .all();
  return json({ batches: results });
}

async function createFbaBatch(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const { results: existing } = await env.DB.prepare(
    `SELECT COUNT(*) as count FROM fba_batches WHERE tenant_id = ?`
  )
    .bind(tenant.id)
    .all();
  const nextNum = (existing[0]?.count || 0) + 1;
  const id = uuid();
  const label = (b.label || "").trim() || `Batch ${nextNum}`;
  await env.DB.prepare(
    `INSERT INTO fba_batches (id, tenant_id, label) VALUES (?, ?, ?)`
  )
    .bind(id, tenant.id, label)
    .run();
  return json({ id, label }, 201);
}

async function deleteFbaBatch(tenant, batchId, env) {
  const batch = await env.DB.prepare(
    `SELECT * FROM fba_batches WHERE id = ? AND tenant_id = ?`
  )
    .bind(batchId, tenant.id)
    .first();
  const { results } = await env.DB.prepare(
    `SELECT * FROM fba_outbound_items WHERE batch_id = ? AND tenant_id = ?`
  )
    .bind(batchId, tenant.id)
    .all();
  for (const row of results || []) {
    await stashDeleted(
      env, tenant, "fba", row.id, row,
      (row.sku || row.shipment_id || "FBA row") + (batch && batch.label ? " · " + batch.label : "")
    );
  }
  await env.DB.prepare(
    `DELETE FROM fba_outbound_items WHERE batch_id = ? AND tenant_id = ?`
  )
    .bind(batchId, tenant.id)
    .run();
  await env.DB.prepare(
    `DELETE FROM fba_batches WHERE id = ? AND tenant_id = ?`
  )
    .bind(batchId, tenant.id)
    .run();
  return json({ ok: true });
}

async function getFbaGrid(request, tenant, env) {
  const url = new URL(request.url);
  let batchId = url.searchParams.get("batchId");
  if (!batchId) batchId = await getOrCreateCurrentBatch(tenant, env);
  const { results } = await env.DB.prepare(
    `SELECT * FROM fba_outbound_items WHERE tenant_id = ? AND batch_id = ? ORDER BY created_at DESC`
  )
    .bind(tenant.id, batchId)
    .all();
  return json({ rows: results, batchId });
}

async function createFbaGridRow(request, tenant, env) {
  const b = await request.json().catch(() => ({}));
  const batchId = b.batch_id || (await getOrCreateCurrentBatch(tenant, env));
  const id = uuid();
  await env.DB.prepare(
    `INSERT INTO fba_outbound_items
       (id, tenant_id, batch_id, ship_date, shipment_id, fulfillment_center, sku, qty,
        size, weight, carrier, tracking, boxes, submitted_by, notes)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      tenant.id,
      batchId,
      b.ship_date || new Date().toISOString().slice(0, 10),
      b.shipment_id || "",
      b.fulfillment_center || "",
      b.sku || "",
      b.qty || 0,
      b.size || "",
      b.weight || null,
      b.carrier || "",
      b.tracking || "",
      b.boxes || null,
      b.submitted_by || "",
      b.notes || ""
    )
    .run();
  return json({ id, batchId }, 201);
}

async function updateFbaGridRow(request, tenant, rowId, env) {
  const b = await request.json().catch(() => ({}));
  const allowed = [
    "ship_date", "shipment_id", "fulfillment_center", "sku", "qty",
    "size", "weight", "carrier", "tracking", "boxes", "submitted_by", "notes",
  ];
  const fields = [], values = [];
  for (const key of allowed) {
    if (key in b) {
      fields.push(`${key} = ?`);
      values.push(b[key]);
    }
  }
  if (!fields.length) return err("Nothing to update");
  values.push(rowId, tenant.id);
  await env.DB.prepare(
    `UPDATE fba_outbound_items SET ${fields.join(", ")} WHERE id = ? AND tenant_id = ?`
  )
    .bind(...values)
    .run();
  return json({ ok: true });
}

async function deleteFbaGridRow(tenant, rowId, env) {
  const row = await env.DB.prepare(
    `SELECT * FROM fba_outbound_items WHERE id = ? AND tenant_id = ?`
  )
    .bind(rowId, tenant.id)
    .first();
  if (row) {
    await stashDeleted(env, tenant, "fba", rowId, row, row.sku || row.shipment_id || "FBA row");
  }
  await env.DB.prepare(
    `DELETE FROM fba_outbound_items WHERE id = ? AND tenant_id = ?`
  )
    .bind(rowId, tenant.id)
    .run();
  return json({ ok: true });
}

// ── Settings ──────────────────────────────────────────────────────

async function getSettings(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT key, value FROM settings WHERE tenant_id = ?`
  )
    .bind(tenant.id)
    .all();
  const settings = {};
  for (const r of results) {
    try {
      settings[r.key] = JSON.parse(r.value);
    } catch {
      settings[r.key] = r.value;
    }
  }
  return json({ settings });
}

async function saveSettings(request, tenant, env) {
  const body = await request.json().catch(() => ({}));
  for (const [key, value] of Object.entries(body)) {
    await env.DB.prepare(
      `INSERT INTO settings (tenant_id, key, value) VALUES (?, ?, ?)
       ON CONFLICT(tenant_id, key) DO UPDATE SET value = excluded.value`
    )
      .bind(tenant.id, key, JSON.stringify(value))
      .run();
  }
  return json({ ok: true });
}

// ── Stripe helpers ────────────────────────────────────────────────

const STRIPE_PRICES = {
  basic: "price_1U8a4YRrPnCkZ2Dx2A94sTLI",
  starter: "price_1U8a7tRrPnCkZ2DxwWu1KRHv",
  pro: "price_1U8aBXRrPnCkZ2DxHXEaZJhA",
};

// Single source of truth for what each plan actually includes — must stay
// in sync with the feature lists on the landing page and billing.html.
const PLAN_LIMITS = {
  trial:   { maxPackers: 3,         vehicle: false, returns: false, fba: false, ai: false, multiLocation: false },
  basic:   { maxPackers: 3,         vehicle: false, returns: false, fba: false, ai: false, multiLocation: false },
  starter: { maxPackers: 10,        vehicle: true,  returns: true,  fba: true,  ai: false, multiLocation: false },
  pro:     { maxPackers: Infinity,  vehicle: true,  returns: true,  fba: true,  ai: true,  multiLocation: true  },
};

function planLimitsFor(tenant) {
  return PLAN_LIMITS[tenant.plan] || PLAN_LIMITS.trial;
}

// Returns an error Response if this feature isn't included in the tenant's
// plan, otherwise null. Use: `const denied = requireFeature(tenant, 'fba'); if (denied) return denied;`
function requireFeature(tenant, feature) {
  const limits = planLimitsFor(tenant);
  if (!limits[feature]) {
    return err(
      `This feature isn't included in your current plan (${tenant.plan}). Upgrade at app.wareplatform.com/billing.html to unlock it.`,
      403
    );
  }
  return null;
}

async function stripeRequest(path, method, body, env) {
  const resp = await fetch("https://api.stripe.com" + path, {
    method,
    headers: {
      Authorization: "Bearer " + env.STRIPE_SECRET_KEY,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body ? new URLSearchParams(body).toString() : undefined,
  });
  return resp.json();
}

async function verifyStripeSignature(body, sigHeader, secret) {
  try {
    const parts = sigHeader.split(",");
    const tPart = parts.find((p) => p.startsWith("t="));
    const v1Part = parts.find((p) => p.startsWith("v1="));
    if (!tPart || !v1Part) return false;
    const timestamp = tPart.slice(2);
    const signature = v1Part.slice(3);
    const payload = timestamp + "." + body;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(payload)
    );
    const expected = Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return expected === signature;
  } catch (e) {
    return false;
  }
}

function getBillingPlans() {
  return json({
    plans: [
      {
        id: "basic",
        name: "Warehub Basic",
        price: 29,
        priceId: STRIPE_PRICES.basic,
        description: "For solo sellers and small teams just getting started.",
        features: [
          "Order queue & barcode scanning",
          "PDF label import (all carriers)",
          "Basic productivity stats",
          "Single warehouse location",
          "Up to 3 packers",
        ],
      },
      {
        id: "starter",
        name: "Warehub Starter",
        price: 79,
        priceId: STRIPE_PRICES.starter,
        description: "1 warehouse location, up to 10 packers",
        features: [
          "Order queue & scanning",
          "PDF label import",
          "Packer time tracking",
          "Vehicle log",
          "Returns intake",
          "FBA outbound",
          "Excel exports",
        ],
      },
      {
        id: "pro",
        name: "Warehub Pro",
        price: 149,
        priceId: STRIPE_PRICES.pro,
        description: "Multi-location, unlimited packers, priority support",
        features: [
          "Everything in Starter",
          "Unlimited packers",
          "Multi-location support",
          "FedEx live tracking",
          "Priority support",
          "Early access to new features",
        ],
      },
    ],
  });
}

async function createCheckoutSession(request, tenant, auth, env) {
  const b = await request.json().catch(() => ({}));
  const priceId = STRIPE_PRICES[b.plan];
  if (!priceId) return err("Invalid plan — choose basic, starter or pro");

  let customerId = tenant.stripe_customer_id;
  if (!customerId) {
    const customer = await stripeRequest(
      "/v1/customers",
      "POST",
      {
        email: auth.userEmail || "",
        name: tenant.name,
        "metadata[tenant_id]": tenant.id,
      },
      env
    );
    if (customer.error) {
      return err("Stripe customer error: " + customer.error.message);
    }
    if (!customer.id) {
      return err("Failed to create Stripe customer — check Stripe API key");
    }
    customerId = customer.id;
    await env.DB.prepare(
      `UPDATE tenants SET stripe_customer_id = ? WHERE id = ?`
    )
      .bind(customerId, tenant.id)
      .run();
  }

  const successUrl =
    b.successUrl || "https://app.wareplatform.com/?billing=success";
  const cancelUrl = b.cancelUrl || "https://app.wareplatform.com/billing.html";

  const session = await stripeRequest(
    "/v1/checkout/sessions",
    "POST",
    {
      customer: customerId,
      mode: "subscription",
      "line_items[0][price]": priceId,
      "line_items[0][quantity]": "1",
      success_url: successUrl,
      cancel_url: cancelUrl,
      "subscription_data[metadata][tenant_id]": tenant.id,
      allow_promotion_codes: "true",
    },
    env
  );

  if (session.error)
    return err("Stripe session error: " + session.error.message);
  if (!session.url) return err("No checkout URL returned from Stripe");
  return json({ url: session.url });
}

async function createBillingPortal(request, tenant, env) {
  if (!tenant.stripe_customer_id) {
    return err("No billing account found — please subscribe first");
  }
  const b = await request.json().catch(() => ({}));
  const returnUrl = b.returnUrl || "https://app.wareplatform.com/billing.html";

  const session = await stripeRequest(
    "/v1/billing_portal/sessions",
    "POST",
    {
      customer: tenant.stripe_customer_id,
      return_url: returnUrl,
    },
    env
  );

  if (session.error) return err(session.error.message);
  return json({ url: session.url });
}

async function handleStripeWebhook(request, env) {
  const body = await request.text();
  const sigHeader = request.headers.get("Stripe-Signature") || "";

  const valid = await verifyStripeSignature(
    body,
    sigHeader,
    env.STRIPE_WEBHOOK_SECRET
  );
  if (!valid) return err("Invalid webhook signature", 400);

  let event;
  try {
    event = JSON.parse(body);
  } catch (e) {
    // Malformed payload — log and ack so Stripe doesn't retry forever on
    // something that will never parse.
    await env.DB.prepare(
      `INSERT INTO billing_events (id, stripe_event, event_type, error)
       VALUES (?, ?, ?, ?)`
    )
      .bind(uuid(), body.slice(0, 4000), "unknown", "JSON parse failed: " + e.message)
      .run();
    return json({ received: true });
  }

  let handlerError = null;
  try {
    if (
      event.type === "customer.subscription.updated" ||
      event.type === "customer.subscription.created"
    ) {
      const sub = event.data.object;
      const custId = sub.customer;
      const status = sub.status;
      const priceId = sub.items?.data?.[0]?.price?.id || "";
      const plan =
        priceId === STRIPE_PRICES.pro
          ? "pro"
          : priceId === STRIPE_PRICES.starter
          ? "starter"
          : priceId === STRIPE_PRICES.basic
          ? "basic"
          : "trial";
      const active = status === "active" || status === "trialing";
      // Always record the current period's end date — this is either the
      // next renewal date (auto-renewing) or the date access cuts off
      // (canceled). cancel_at_period_end tells the frontend which case it is.
      const periodEnd = sub.current_period_end
        ? new Date(sub.current_period_end * 1000).toISOString()
        : null;
      const result = await env.DB.prepare(
        `UPDATE tenants SET plan = ?, plan_expires_at = ?, stripe_subscription_id = ?,
                cancel_at_period_end = ?
         WHERE stripe_customer_id = ?`
      )
        .bind(
          active ? plan : "trial",
          periodEnd,
          sub.id,
          sub.cancel_at_period_end ? 1 : 0,
          custId
        )
        .run();
      // No tenant matched this customer ID — this event silently did
      // nothing, which is exactly the class of bug that went undetected
      // for days. Flag it instead of letting it disappear.
      if (!result.meta || result.meta.changes === 0) {
        handlerError = `No tenant found with stripe_customer_id=${custId}`;
      }
    }

    if (event.type === "customer.subscription.deleted") {
      const custId = event.data.object.customer;
      const result = await env.DB.prepare(
        `UPDATE tenants SET plan = 'trial', plan_expires_at = datetime('now')
         WHERE stripe_customer_id = ?`
      )
        .bind(custId)
        .run();
      if (!result.meta || result.meta.changes === 0) {
        handlerError = `No tenant found with stripe_customer_id=${custId}`;
      }
    }

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const tenantId =
        session.subscription_data?.metadata?.tenant_id ||
        session.metadata?.tenant_id;
      if (tenantId && session.customer) {
        const result = await env.DB.prepare(
          `UPDATE tenants SET stripe_customer_id = ? WHERE id = ?`
        )
          .bind(session.customer, tenantId)
          .run();
        if (!result.meta || result.meta.changes === 0) {
          handlerError = `No tenant found with id=${tenantId}`;
        }
      } else {
        handlerError = "checkout.session.completed missing tenant_id metadata";
      }
    }
  } catch (e) {
    console.error("[Warehub webhook]", event.type, e.message);
    handlerError = e.message;
  }

  // Always record what happened — success or failure — so nothing goes
  // silently missing the way it did before.
  await env.DB.prepare(
    `INSERT INTO billing_events (id, stripe_event, event_type, error)
     VALUES (?, ?, ?, ?)`
  )
    .bind(uuid(), body.slice(0, 4000), event.type || "unknown", handlerError)
    .run();

  return json({ received: true });
}

// ══════════════════════════════════════════════════════════════════
//  AI SELF-LEARNING SYSTEM
// ══════════════════════════════════════════════════════════════════

async function logEvent(request, tenant, auth, env) {
  const b = await request.json().catch(() => ({}));
  const { eventType, entityType, entityId, payload } = b;
  if (!eventType) return err("eventType required");

  await env.DB.prepare(
    `INSERT INTO events (id, tenant_id, user_id, event_type, entity_type, entity_id, payload)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      uuid(),
      tenant.id,
      auth.userId,
      eventType,
      entityType || null,
      entityId || null,
      JSON.stringify(payload || {})
    )
    .run();

  return json({ ok: true });
}

async function getInsights(tenant, env) {
  const { results } = await env.DB.prepare(
    `SELECT * FROM insights
     WHERE tenant_id = ?
       AND (expires_at IS NULL OR expires_at > unixepoch())
     ORDER BY created_at DESC
     LIMIT 50`
  )
    .bind(tenant.id)
    .all();

  return json({ insights: results });
}

async function markInsightRead(tenant, insightId, env) {
  await env.DB.prepare(
    `UPDATE insights SET is_read = 1
     WHERE id = ? AND tenant_id = ?`
  )
    .bind(insightId, tenant.id)
    .run();
  return json({ ok: true });
}

// ══════════════════════════════════════════════════════════════════
//  NIGHTLY ANALYSIS — runs via Cloudflare cron at 02:00 UTC
// ══════════════════════════════════════════════════════════════════

async function runNightlyAnalysis(env) {
  console.log("[Warehub AI] Starting nightly analysis");

  const { results: tenants } = await env.DB.prepare(
    `SELECT id, name FROM tenants WHERE plan != 'suspended'`
  ).all();

  for (const tenant of tenants) {
    try {
      await analyzeTenant(tenant, env);
    } catch (e) {
      console.error(`[Warehub AI] Failed for tenant ${tenant.id}:`, e.message);
    }
  }

  await env.DB.prepare(
    `DELETE FROM insights WHERE created_at < unixepoch() - 2592000`
  ).run();

  console.log("[Warehub AI] Nightly analysis complete");

  try {
    await reconcileBilling(env);
  } catch (e) {
    console.error("[Warehub Reconcile] Failed:", e.message);
  }
}

// ══════════════════════════════════════════════════════════════════
//  NIGHTLY RECONCILIATION — catches drift between D1 and Stripe that
//  a missed/failed webhook would otherwise leave undetected
// ══════════════════════════════════════════════════════════════════

async function reconcileBilling(env) {
  console.log("[Warehub Reconcile] Starting billing reconciliation");

  const { results: tenants } = await env.DB.prepare(
    `SELECT id, name, plan, stripe_customer_id, stripe_subscription_id,
            plan_expires_at, cancel_at_period_end
     FROM tenants
     WHERE stripe_customer_id IS NOT NULL`
  ).all();

  let issues = 0;

  for (const tenant of tenants) {
    try {
      // Ask Stripe what's actually true for this customer, independent of
      // whatever our own webhook history says.
      const subs = await stripeRequest(
        `/v1/subscriptions?customer=${tenant.stripe_customer_id}&status=all&limit=10`,
        "GET",
        null,
        env
      );
      if (subs.error) {
        await flagIssue(env, tenant.id, `Stripe API error: ${subs.error.message}`, tenant.plan, null);
        issues++;
        continue;
      }

      const activeSubs = (subs.data || []).filter(
        (s) => s.status === "active" || s.status === "trialing"
      );

      if (tenant.plan !== "trial" && activeSubs.length === 0) {
        // D1 thinks this tenant is paying; Stripe says no active subscription exists.
        await flagIssue(
          env,
          tenant.id,
          "Tenant marked as paid in D1 but has no active Stripe subscription",
          tenant.plan,
          "none"
        );
        issues++;
      } else if (activeSubs.length > 1) {
        // Seen this exact scenario today — duplicate subscriptions racing
        // each other for which one "wins" in D1.
        await flagIssue(
          env,
          tenant.id,
          `Tenant has ${activeSubs.length} simultaneous active Stripe subscriptions`,
          tenant.plan,
          activeSubs.map((s) => s.id).join(",")
        );
        issues++;
      } else if (activeSubs.length === 1) {
        const sub = activeSubs[0];
        const priceId = sub.items?.data?.[0]?.price?.id || "";
        const stripePlan =
          priceId === STRIPE_PRICES.pro
            ? "pro"
            : priceId === STRIPE_PRICES.starter
            ? "starter"
            : priceId === STRIPE_PRICES.basic
            ? "basic"
            : "unknown";
        if (stripePlan !== tenant.plan) {
          await flagIssue(
            env,
            tenant.id,
            `D1 plan (${tenant.plan}) does not match Stripe's active subscription plan (${stripePlan})`,
            tenant.plan,
            sub.status
          );
          issues++;
        }
        if (tenant.stripe_subscription_id !== sub.id) {
          await flagIssue(
            env,
            tenant.id,
            `D1 stripe_subscription_id is stale or missing (Stripe has ${sub.id})`,
            tenant.plan,
            sub.status
          );
          issues++;
        }
      }
    } catch (e) {
      console.error(`[Warehub Reconcile] Failed for tenant ${tenant.id}:`, e.message);
    }
  }

  console.log(`[Warehub Reconcile] Complete — ${issues} issue(s) flagged`);
}

async function flagIssue(env, tenantId, issue, d1Plan, stripeStatus) {
  // Avoid re-flagging the exact same unresolved issue every night.
  const existing = await env.DB.prepare(
    `SELECT id FROM reconciliation_issues
     WHERE tenant_id = ? AND issue = ? AND resolved = 0`
  )
    .bind(tenantId, issue)
    .first();
  if (existing) return;

  await env.DB.prepare(
    `INSERT INTO reconciliation_issues (id, tenant_id, issue, d1_plan, stripe_status)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(uuid(), tenantId, issue, d1Plan, stripeStatus)
    .run();
}

async function analyzeTenant(tenant, env) {
  const thirtyDaysAgo = Math.floor(Date.now() / 1000) - 30 * 86400;
  const sevenDaysAgo = Math.floor(Date.now() / 1000) - 7 * 86400;
  const oneDayAgo = Math.floor(Date.now() / 1000) - 86400;

  const { results: eventCounts } = await env.DB.prepare(
    `SELECT event_type, COUNT(*) as cnt,
            MAX(occurred_at) as last_seen
     FROM events
     WHERE tenant_id = ? AND occurred_at > ?
     GROUP BY event_type`
  )
    .bind(tenant.id, thirtyDaysAgo)
    .all();

  if (!eventCounts.length) return;

  const { results: dailyActivity } = await env.DB.prepare(
    `SELECT date(occurred_at, 'unixepoch') as day,
            event_type, COUNT(*) as cnt
     FROM events
     WHERE tenant_id = ? AND occurred_at > ?
     GROUP BY day, event_type
     ORDER BY day DESC`
  )
    .bind(tenant.id, sevenDaysAgo)
    .all();

  const { results: yesterdayEvents } = await env.DB.prepare(
    `SELECT event_type, COUNT(*) as cnt
     FROM events
     WHERE tenant_id = ? AND occurred_at > ?
     GROUP BY event_type`
  )
    .bind(tenant.id, oneDayAgo)
    .all();

  const { results: recentSamples } = await env.DB.prepare(
    `SELECT event_type, payload, occurred_at
     FROM events
     WHERE tenant_id = ? AND occurred_at > ?
     ORDER BY occurred_at DESC
     LIMIT 40`
  )
    .bind(tenant.id, sevenDaysAgo)
    .all();

  const context = {
    tenantName: tenant.name,
    analysisDate: new Date().toISOString().split("T")[0],
    last30Days: eventCounts,
    last7DaysByDay: dailyActivity,
    yesterday: yesterdayEvents,
    recentSamples: recentSamples.slice(0, 20),
  };

  let aiInsights = [];

  if (env.ANTHROPIC_KEY) {
    try {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": env.ANTHROPIC_KEY,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: "claude-haiku-4-5-20251001",
          max_tokens: 1200,
          messages: [
            {
              role: "user",
              content:
                `You are analyzing 30 days of warehouse operations data for "${tenant.name}".\n` +
                `Generate 3-5 specific, actionable insights based on the activity patterns below.\n` +
                `Focus on: efficiency trends, anomalies, predictions, and concrete recommendations.\n\n` +
                `Return ONLY a valid JSON array (no markdown, no explanation):\n` +
                `[{"insight_type":"velocity_trend|reorder_alert|anomaly|performance|digest",` +
                `"severity":"info|warning|critical","title":"short title","body":"2-3 sentences max"}]\n\n` +
                `DATA:\n${JSON.stringify(context, null, 2)}`,
            },
          ],
        }),
      });

      if (resp.ok) {
        const data = await resp.json();
        const raw = data.content?.[0]?.text || "[]";
        const cleaned = raw
          .replace(/```json?/g, "")
          .replace(/```/g, "")
          .trim();
        aiInsights = JSON.parse(cleaned);
        if (!Array.isArray(aiInsights)) aiInsights = [];
      }
    } catch (e) {
      console.error("[Warehub AI] Claude call failed:", e.message);
    }
  }

  if (!aiInsights.length) {
    aiInsights = generateRuleBasedInsights(context);
  }

  await env.DB.prepare(
    `DELETE FROM insights
     WHERE tenant_id = ? AND created_at > unixepoch() - 86400`
  )
    .bind(tenant.id)
    .run();

  const expiresAt = Math.floor(Date.now() / 1000) + 7 * 86400;

  for (const ins of aiInsights.slice(0, 6)) {
    await env.DB.prepare(
      `INSERT INTO insights (id, tenant_id, insight_type, title, body, severity, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        uuid(),
        tenant.id,
        ins.insight_type || "digest",
        String(ins.title || "").slice(0, 120),
        String(ins.body || "").slice(0, 600),
        ins.severity || "info",
        expiresAt
      )
      .run();
  }

  console.log(
    `[Warehub AI] ${aiInsights.length} insights written for tenant ${tenant.id}`
  );
}

function generateRuleBasedInsights(ctx) {
  const insights = [];
  const counts = {};
  for (const e of ctx.last30Days) counts[e.event_type] = e.cnt;

  const packed = counts["order_packed"] || 0;
  if (packed > 0) {
    const perDay = (packed / 30).toFixed(1);
    insights.push({
      insight_type: "velocity_trend",
      severity: "info",
      title: `${perDay} orders packed per day (30-day avg)`,
      body:
        `Your warehouse processed ${packed} orders in the last 30 days, averaging ${perDay}/day. ` +
        `Use this as a baseline to spot slowdowns or peak days.`,
    });
  }

  const returns = counts["return_logged"] || 0;
  if (packed > 0 && returns > 0) {
    const rate = ((returns / packed) * 100).toFixed(1);
    const sev = rate > 10 ? "warning" : "info";
    insights.push({
      insight_type: "anomaly",
      severity: sev,
      title: `Return rate: ${rate}%`,
      body:
        `${returns} returns logged against ${packed} packed orders this month (${rate}% rate). ` +
        (sev === "warning"
          ? "This is above typical 10% — investigate which SKUs are driving returns."
          : "This is within a healthy range."),
    });
  }

  const fba = counts["fba_created"] || 0;
  if (fba > 0) {
    insights.push({
      insight_type: "performance",
      severity: "info",
      title: `${fba} FBA shipments initiated this month`,
      body:
        `On average you're sending ${(fba / 4).toFixed(
          1
        )} FBA batches per week. ` +
        `Consider grouping shipments to reduce per-unit prep cost.`,
    });
  }

  if (!ctx.yesterday.length) {
    insights.push({
      insight_type: "digest",
      severity: "info",
      title: "No activity recorded yesterday",
      body:
        "The warehouse was quiet yesterday — or data was not synced. " +
        "Make sure the app stays open during shift hours for full telemetry.",
    });
  }

  return insights;
}
