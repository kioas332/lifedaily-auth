/**
 * Login with Life Daily: the OAuth 2.1 authorization code flow with PKCE against Life Daily ID
 * (the AIGateway Supabase project), for browser apps. Zero dependencies.
 *
 *   const lifeDaily = createLifeDailyAuth({ issuer, clientId, redirectUri })
 *   button.onclick = () => lifeDaily.signIn()
 *   // on the redirect page:
 *   const { returnTo } = await lifeDaily.handleCallback()
 *   // in supabase-js for the app's own project:
 *   createClient(url, key, { accessToken: () => lifeDaily.getAccessToken() })
 */

export interface LifeDailyAuthOptions {
  /** Life Daily ID issuer, e.g. https://<ref>.supabase.co/auth/v1 (no trailing slash). */
  issuer: string;
  /** The app's OAuth client id (a public client registered in Life Daily ID). */
  clientId: string;
  /** Exactly one of the redirect URIs registered for the client. */
  redirectUri: string;
  /** Space-separated OpenID scopes. Default "openid email profile". */
  scope?: string;
  /** Where the session lives. Default window.localStorage. */
  storage?: Storage;
  /** Where the one-time sign-in state lives (PKCE verifier). Default window.sessionStorage. */
  flowStorage?: Storage;
  /** Storage key prefix. Default "lifedaily.auth". Change it if two clients share one origin. */
  storageKey?: string;
  /** Refresh this many seconds before the access token expires. Default 60. */
  refreshMarginSeconds?: number;
  /** For tests and non-browser runtimes. Default globalThis.fetch. */
  fetch?: typeof fetch;
  /** For tests. Default () => Date.now(). */
  now?: () => number;
  /** For tests. Default window.location.assign. */
  navigate?: (url: string) => void;
}

/** Claims in a Life Daily access token. `app` and `app_role` come from shared.app_access. */
export interface LifeDailyClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  email?: string;
  phone?: string;
  role: string;
  session_id?: string;
  client_id?: string;
  /** The app key in shared.apps, e.g. "lcs" or "lifeos". */
  app?: string;
  /** The person's role in this app, e.g. "member" or "admin". */
  app_role?: string;
  user_metadata?: Record<string, unknown>;
  app_metadata?: Record<string, unknown>;
  [claim: string]: unknown;
}

export interface LifeDailySession {
  accessToken: string;
  refreshToken: string;
  idToken?: string;
  /** Epoch milliseconds. */
  expiresAt: number;
  scope: string;
  user: LifeDailyClaims;
}

export type LifeDailyErrorCode =
  | "access_denied"
  | "invalid_state"
  | "missing_code"
  | "token_exchange_failed"
  | "refresh_failed"
  | "not_signed_in";

export class LifeDailyAuthError extends Error {
  constructor(
    readonly code: LifeDailyErrorCode,
    message: string,
    readonly detail?: unknown,
  ) {
    super(message);
    this.name = "LifeDailyAuthError";
  }
}

export interface LifeDailyAuth {
  /** Sends the browser to Life Daily to sign in. `returnTo` comes back from handleCallback. */
  signIn(options?: { returnTo?: string; prompt?: string }): Promise<void>;
  /** Call on the redirect page. Exchanges the code and stores the session. */
  handleCallback(url?: string): Promise<{ session: LifeDailySession; returnTo: string | null }>;
  /** The stored session, without refreshing it. */
  getSession(): LifeDailySession | null;
  /** A valid access token (refreshed if it expires soon), or null when signed out. */
  getAccessToken(): Promise<string | null>;
  /** Forgets the session here and ends it at Life Daily. */
  signOut(): Promise<void>;
  /** Hears every sign-in, refresh and sign-out, in this tab and in others. */
  onChange(listener: (session: LifeDailySession | null) => void): () => void;
  /** useSyncExternalStore-friendly pair. */
  subscribe(listener: () => void): () => void;
  getSnapshot(): LifeDailySession | null;
}

interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  expires_in?: number;
  scope?: string;
  error?: string;
  error_description?: string;
  /** Supabase Auth puts its message here (e.g. the access hook's refusal). */
  msg?: string;
}

function messageOf(body: TokenResponse): string | undefined {
  return body.error_description ?? body.msg;
}

interface FlowState {
  verifier: string;
  state: string;
  returnTo: string | null;
  createdAt: number;
}

const FLOW_TTL_MS = 15 * 60 * 1000;

function base64Url(bytes: Uint8Array): string {
  let text = "";
  for (const b of bytes) text += String.fromCharCode(b);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomString(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64Url(buf);
}

async function challengeFor(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64Url(new Uint8Array(digest));
}

/** Reads a JWT's claims without verifying it. The app's Supabase project verifies the signature. */
export function decodeClaims(jwt: string): LifeDailyClaims {
  const part = jwt.split(".")[1];
  if (!part) throw new Error("Not a JWT");
  const padded = part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=");
  const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes)) as LifeDailyClaims;
}

export function createLifeDailyAuth(options: LifeDailyAuthOptions): LifeDailyAuth {
  const issuer = options.issuer.replace(/\/+$/, "");
  const scope = options.scope ?? "openid email profile";
  const prefix = options.storageKey ?? "lifedaily.auth";
  const sessionKey = `${prefix}.session`;
  const flowKey = `${prefix}.flow`;
  const marginMs = (options.refreshMarginSeconds ?? 60) * 1000;
  const doFetch = options.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
  const now = options.now ?? (() => Date.now());
  const navigate = options.navigate ?? ((url: string) => window.location.assign(url));
  const storage = () => options.storage ?? window.localStorage;
  const flowStorage = () => options.flowStorage ?? window.sessionStorage;

  const listeners = new Set<(session: LifeDailySession | null) => void>();
  let cached: { raw: string | null; session: LifeDailySession | null } | undefined;
  let refreshing: Promise<LifeDailySession | null> | null = null;

  function read(): LifeDailySession | null {
    const raw = storage().getItem(sessionKey);
    if (cached && cached.raw === raw) return cached.session;
    let session: LifeDailySession | null = null;
    if (raw) {
      try {
        session = JSON.parse(raw) as LifeDailySession;
      } catch {
        session = null;
      }
    }
    cached = { raw, session };
    return session;
  }

  function emit(session: LifeDailySession | null) {
    for (const listener of [...listeners]) listener(session);
  }

  function write(session: LifeDailySession | null) {
    if (session) storage().setItem(sessionKey, JSON.stringify(session));
    else storage().removeItem(sessionKey);
    emit(read());
  }

  if (typeof window !== "undefined" && !options.storage) {
    window.addEventListener("storage", (event) => {
      if (event.key === sessionKey) emit(read());
    });
  }

  function toSession(body: TokenResponse, previous?: LifeDailySession | null): LifeDailySession {
    const user = decodeClaims(body.access_token);
    const expiresAt = body.expires_in ? now() + body.expires_in * 1000 : user.exp * 1000;
    return {
      accessToken: body.access_token,
      // Refresh tokens may rotate: keep the old one only when no new one came back.
      refreshToken: body.refresh_token ?? previous?.refreshToken ?? "",
      idToken: body.id_token ?? previous?.idToken,
      expiresAt,
      scope: body.scope ?? previous?.scope ?? scope,
      user,
    };
  }

  async function tokenRequest(params: Record<string, string>): Promise<{ ok: boolean; body: TokenResponse; status: number }> {
    const response = await doFetch(`${issuer}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams(params).toString(),
    });
    let body: TokenResponse;
    try {
      body = (await response.json()) as TokenResponse;
    } catch {
      body = { access_token: "", error: "invalid_response" };
    }
    return { ok: response.ok && Boolean(body.access_token), body, status: response.status };
  }

  async function refresh(current: LifeDailySession): Promise<LifeDailySession | null> {
    const { ok, body, status } = await tokenRequest({
      grant_type: "refresh_token",
      refresh_token: current.refreshToken,
      client_id: options.clientId,
    });
    if (!ok) {
      // Another tab may have rotated the token first: use theirs if it is newer.
      const latest = read();
      if (latest && latest.refreshToken !== current.refreshToken && latest.expiresAt - marginMs > now()) {
        return latest;
      }
      // 400/401: the grant is gone (revoked, signed out elsewhere). 403: Life Daily no longer
      // lets this person into the app. Either way, sign out here too.
      if (status === 400 || status === 401 || status === 403) {
        write(null);
        return null;
      }
      throw new LifeDailyAuthError("refresh_failed", messageOf(body) ?? "Could not refresh the session.", body);
    }
    const next = toSession(body, current);
    write(next);
    return next;
  }

  return {
    async signIn({ returnTo, prompt } = {}) {
      const verifier = randomString(48);
      const state = randomString(16);
      const flow: FlowState = { verifier, state, returnTo: returnTo ?? null, createdAt: now() };
      flowStorage().setItem(flowKey, JSON.stringify(flow));
      const url = new URL(`${issuer}/oauth/authorize`);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("redirect_uri", options.redirectUri);
      url.searchParams.set("scope", scope);
      url.searchParams.set("state", state);
      url.searchParams.set("code_challenge", await challengeFor(verifier));
      url.searchParams.set("code_challenge_method", "S256");
      if (prompt) url.searchParams.set("prompt", prompt);
      navigate(url.toString());
    },

    async handleCallback(href) {
      const url = new URL(href ?? window.location.href);
      const params = url.searchParams;
      const rawFlow = flowStorage().getItem(flowKey);
      flowStorage().removeItem(flowKey);

      const error = params.get("error");
      if (error) {
        throw new LifeDailyAuthError(
          error === "access_denied" ? "access_denied" : "token_exchange_failed",
          params.get("error_description") ?? (error === "access_denied" ? "Sign-in was cancelled." : error),
        );
      }
      const flow = rawFlow ? (JSON.parse(rawFlow) as FlowState) : null;
      if (!flow || flow.state !== params.get("state") || now() - flow.createdAt > FLOW_TTL_MS) {
        throw new LifeDailyAuthError("invalid_state", "This sign-in link doesn't match. Start the sign-in again.");
      }
      const code = params.get("code");
      if (!code) throw new LifeDailyAuthError("missing_code", "Life Daily didn't return a sign-in code.");

      const { ok, body } = await tokenRequest({
        grant_type: "authorization_code",
        code,
        redirect_uri: options.redirectUri,
        client_id: options.clientId,
        code_verifier: flow.verifier,
      });
      if (!ok) {
        throw new LifeDailyAuthError(
          "token_exchange_failed",
          messageOf(body) ?? "Life Daily didn't accept the sign-in. Start it again.",
          body,
        );
      }
      const session = toSession(body);
      write(session);
      return { session, returnTo: flow.returnTo };
    },

    getSession: read,

    async getAccessToken() {
      const session = read();
      if (!session) return null;
      if (session.expiresAt - marginMs > now()) return session.accessToken;
      if (!session.refreshToken) {
        write(null);
        return null;
      }
      refreshing ??= refresh(session).finally(() => {
        refreshing = null;
      });
      const next = await refreshing;
      return next?.accessToken ?? null;
    },

    async signOut() {
      const session = read();
      write(null);
      if (!session) return;
      try {
        await doFetch(`${issuer}/logout?scope=local`, {
          method: "POST",
          headers: { Authorization: `Bearer ${session.accessToken}` },
        });
      } catch {
        // Signed out here already; the refresh token expires on its own.
      }
    },

    onChange(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },

    subscribe(listener) {
      const wrapped = () => listener();
      listeners.add(wrapped);
      return () => listeners.delete(wrapped);
    },

    getSnapshot: read,
  };
}
