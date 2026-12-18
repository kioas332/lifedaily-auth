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
export type LifeDailyErrorCode = "access_denied" | "invalid_state" | "missing_code" | "token_exchange_failed" | "refresh_failed" | "not_signed_in";
export declare class LifeDailyAuthError extends Error {
    readonly code: LifeDailyErrorCode;
    readonly detail?: unknown;
    constructor(code: LifeDailyErrorCode, message: string, detail?: unknown);
}
export interface LifeDailyAuth {
    /** Sends the browser to Life Daily to sign in. `returnTo` comes back from handleCallback. */
    signIn(options?: {
        returnTo?: string;
        prompt?: string;
    }): Promise<void>;
    /** Call on the redirect page. Exchanges the code and stores the session. */
    handleCallback(url?: string): Promise<{
        session: LifeDailySession;
        returnTo: string | null;
    }>;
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
/** Reads a JWT's claims without verifying it. The app's Supabase project verifies the signature. */
export declare function decodeClaims(jwt: string): LifeDailyClaims;
export declare function createLifeDailyAuth(options: LifeDailyAuthOptions): LifeDailyAuth;
