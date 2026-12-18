// @vitest-environment jsdom
import { beforeEach, describe, expect, it, vi } from "vitest";

import { createLifeDailyAuth, decodeClaims, LifeDailyAuthError } from "./index.js";

const issuer = "https://ref.supabase.co/auth/v1";
const clientId = "client-123";
const redirectUri = "http://localhost:5173/auth/callback";

function jwt(claims: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc({ alg: "ES256", kid: "k" })}.${enc(claims)}.sig`;
}

function tokenBody(sub = "user-1", refresh = "r1", expiresIn = 3600) {
  return {
    access_token: jwt({ sub, iss: issuer, aud: "authenticated", role: "authenticated", exp: 0, iat: 0, app: "lcs", app_role: "member", email: "a@b.co" }),
    refresh_token: refresh,
    expires_in: expiresIn,
    scope: "openid email profile",
    token_type: "bearer",
  };
}

function setup(fetchImpl: (url: string, init: RequestInit) => Promise<Response>, clock = { t: 1_000_000 }) {
  const navigate = vi.fn<(url: string) => void>();
  const fetchSpy = vi.fn(fetchImpl);
  const auth = createLifeDailyAuth({
    issuer: `${issuer}/`,
    clientId,
    redirectUri,
    fetch: fetchSpy as unknown as typeof fetch,
    now: () => clock.t,
    navigate,
  });
  return { auth, navigate, fetchSpy, clock };
}

const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));

async function signInAndReturn(auth: ReturnType<typeof setup>["auth"], navigate: ReturnType<typeof setup>["navigate"]) {
  await auth.signIn({ returnTo: "/projects" });
  const authorize = new URL(navigate.mock.calls[0]![0]);
  const state = authorize.searchParams.get("state")!;
  return { authorize, state };
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

describe("signIn", () => {
  it("sends the browser to the authorize endpoint with PKCE S256", async () => {
    const { auth, navigate } = setup(() => json({}));
    const { authorize } = await signInAndReturn(auth, navigate);
    expect(authorize.origin + authorize.pathname).toBe(`${issuer}/oauth/authorize`);
    expect(Object.fromEntries(authorize.searchParams)).toMatchObject({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: "openid email profile",
      code_challenge_method: "S256",
    });
    const flow = JSON.parse(sessionStorage.getItem("lifedaily.auth.flow")!);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(flow.verifier));
    expect(authorize.searchParams.get("code_challenge")).toBe(Buffer.from(digest).toString("base64url"));
  });
});

describe("handleCallback", () => {
  it("exchanges the code, stores the session and returns returnTo", async () => {
    const { auth, navigate, fetchSpy } = setup(() => json(tokenBody()));
    const { state } = await signInAndReturn(auth, navigate);
    const flow = JSON.parse(sessionStorage.getItem("lifedaily.auth.flow")!);

    const { session, returnTo } = await auth.handleCallback(`${redirectUri}?code=abc&state=${state}`);

    expect(returnTo).toBe("/projects");
    expect(session.user).toMatchObject({ sub: "user-1", app: "lcs", app_role: "member" });
    expect(session.expiresAt).toBe(1_000_000 + 3_600_000);
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(url).toBe(`${issuer}/oauth/token`);
    expect(Object.fromEntries(new URLSearchParams(String(init.body)))).toEqual({
      grant_type: "authorization_code",
      code: "abc",
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: flow.verifier,
    });
    expect(auth.getSession()?.refreshToken).toBe("r1");
    expect(sessionStorage.getItem("lifedaily.auth.flow")).toBeNull();
  });

  it("refuses a state it did not start", async () => {
    const { auth, navigate } = setup(() => json(tokenBody()));
    await signInAndReturn(auth, navigate);
    await expect(auth.handleCallback(`${redirectUri}?code=abc&state=forged`)).rejects.toMatchObject({
      code: "invalid_state",
    });
    expect(auth.getSession()).toBeNull();
  });

  it("reports a cancelled sign-in", async () => {
    const { auth, navigate } = setup(() => json(tokenBody()));
    const { state } = await signInAndReturn(auth, navigate);
    const err = await auth.handleCallback(`${redirectUri}?error=access_denied&state=${state}`).catch((e) => e);
    expect(err).toBeInstanceOf(LifeDailyAuthError);
    expect(err.code).toBe("access_denied");
  });

  it("surfaces a refused exchange (e.g. no access to a closed app)", async () => {
    const { auth, navigate } = setup(() =>
      json({ code: 403, error_code: "unknown", msg: "Your Life Daily account does not have access to LCS." }, 403),
    );
    const { state } = await signInAndReturn(auth, navigate);
    await expect(auth.handleCallback(`${redirectUri}?code=abc&state=${state}`)).rejects.toMatchObject({
      code: "token_exchange_failed",
      message: "Your Life Daily account does not have access to LCS.",
    });
  });
});

describe("getAccessToken", () => {
  async function signedIn(fetchImpl: Parameters<typeof setup>[0]) {
    const ctx = setup(fetchImpl);
    const { state } = await signInAndReturn(ctx.auth, ctx.navigate);
    await ctx.auth.handleCallback(`${redirectUri}?code=abc&state=${state}`);
    ctx.fetchSpy.mockClear();
    return ctx;
  }

  it("returns null when signed out", async () => {
    const { auth } = setup(() => json({}));
    expect(await auth.getAccessToken()).toBeNull();
  });

  it("returns the stored token while it is fresh", async () => {
    const { auth, fetchSpy } = await signedIn(() => json(tokenBody()));
    expect(await auth.getAccessToken()).toBe(auth.getSession()!.accessToken);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refreshes once near expiry, even with concurrent callers, and keeps the rotated token", async () => {
    let calls = 0;
    const ctx = await signedIn(() => {
      calls += 1;
      return json(calls === 1 ? tokenBody() : tokenBody("user-1", "r2"));
    });
    ctx.fetchSpy.mockImplementation(() => json(tokenBody("user-1", "r2")));
    ctx.clock.t += 3_600_000 - 30_000; // inside the 60 s margin
    const [a, b] = await Promise.all([ctx.auth.getAccessToken(), ctx.auth.getAccessToken()]);
    expect(a).toBe(b);
    expect(ctx.fetchSpy).toHaveBeenCalledTimes(1);
    const body = Object.fromEntries(new URLSearchParams(String(ctx.fetchSpy.mock.calls[0]![1].body)));
    expect(body).toEqual({ grant_type: "refresh_token", refresh_token: "r1", client_id: clientId });
    expect(ctx.auth.getSession()?.refreshToken).toBe("r2");
  });

  it.each([
    [400, { error: "invalid_grant" }],
    [403, { code: 403, msg: "Your Life Daily account does not have access to LCS." }],
  ])("signs out when refresh is refused with %i", async (status, body) => {
    const ctx = await signedIn(() => json(tokenBody()));
    ctx.fetchSpy.mockImplementation(() => json(body, status));
    const seen: unknown[] = [];
    ctx.auth.onChange((s) => seen.push(s));
    ctx.clock.t += 3_600_000;
    expect(await ctx.auth.getAccessToken()).toBeNull();
    expect(ctx.auth.getSession()).toBeNull();
    expect(seen).toEqual([null]);
  });
});

describe("signOut", () => {
  it("clears the session and ends it at Life Daily", async () => {
    const ctx = setup(() => json(tokenBody()));
    const { state } = await signInAndReturn(ctx.auth, ctx.navigate);
    await ctx.auth.handleCallback(`${redirectUri}?code=abc&state=${state}`);
    const token = ctx.auth.getSession()!.accessToken;
    ctx.fetchSpy.mockImplementation(() => Promise.resolve(new Response(null, { status: 204 })));
    await ctx.auth.signOut();
    expect(ctx.auth.getSession()).toBeNull();
    const [url, init] = ctx.fetchSpy.mock.calls.at(-1)!;
    expect(url).toBe(`${issuer}/logout?scope=local`);
    expect((init.headers as Record<string, string>).Authorization).toBe(`Bearer ${token}`);
  });
});

describe("decodeClaims", () => {
  it("reads base64url payloads with unicode", () => {
    expect(decodeClaims(jwt({ sub: "x", name: "José ✓" })).name).toBe("José ✓");
  });
});
