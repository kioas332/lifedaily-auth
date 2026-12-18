# @lifedaily/auth

Login with Life Daily for browser apps: OAuth 2.1 authorization code + PKCE against Life Daily ID,
token storage, refresh with rotation, cross-tab sync, and a `useSyncExternalStore`-friendly API.
No dependencies.

```ts
const lifeDaily = createLifeDailyAuth({ issuer, clientId, redirectUri })
lifeDaily.signIn({ returnTo: "/projects" })            // sign-in button
const { returnTo } = await lifeDaily.handleCallback()   // /auth/callback route
createClient(url, key, { accessToken: () => lifeDaily.getAccessToken() })
```

## Install

```jsonc
// package.json of the web app
"dependencies": { "@lifedaily/auth": "github:kioas332/lifedaily-auth#v0.1.0" }
```

The built `dist/` is in the repository, so nothing runs on install. Pin a tag. For local work on
the SDK itself, point at a checkout instead: `"@lifedaily/auth": "file:../../lifedaily-auth"`.

## Before you start

| | Value |
|---|---|
| Issuer | `https://zkjuogyqsqambshuqzmw.supabase.co/auth/v1` |
| Discovery | `<issuer>/.well-known/openid-configuration` |
| Life OS client id | `c1b1d4ba-a0e0-4919-982f-31040b4c2070` (app key `lifeos`) |
| LCS client id | `adfeef16-d07d-4166-b2dd-fcd517ebee12` (app key `lcs`) |
| Registered redirect URIs | Life OS: `http://localhost:5173/auth/callback`, `http://localhost:4174/auth/callback`; LCS: `http://localhost:5173/auth/callback`, `http://localhost:4173/auth/callback` |

- Clients are public (PKCE, no secret). A new app, or a new origin for an existing app (preview,
  production), has to be registered by the Life Daily ID team first: redirect URIs must match exactly.
- The app's own Supabase project must trust Life Daily as a Third-Party Auth provider (Custom OIDC
  with the issuer above). It is already on for Life OS and LCS.
- Access tokens are ES256 JWTs: `sub` (the same person UUID in every Life Daily app), `email`,
  `role: "authenticated"`, `user_metadata.full_name`, plus `app` (the app key) and `app_role` (the
  person's role in that app, default `member`). A closed app refuses people without access: sign-in
  and refresh fail with 403 "Your Life Daily account does not have access to …".

## Create the client

```ts
// src/lib/life-daily.ts
import { createLifeDailyAuth } from "@lifedaily/auth"

export const lifeDaily = createLifeDailyAuth({
  issuer: import.meta.env.VITE_LIFE_DAILY_ISSUER,      // https://zkjuogyqsqambshuqzmw.supabase.co/auth/v1
  clientId: import.meta.env.VITE_LIFE_DAILY_CLIENT_ID, // the app's client id above
  redirectUri: `${window.location.origin}/auth/callback`,
})
```

## Point supabase-js at the Life Daily token

```ts
import { createClient } from "@supabase/supabase-js"
import { lifeDaily } from "@/lib/life-daily"

export const supabase = createClient(url, publishableKey, {
  accessToken: () => lifeDaily.getAccessToken(), // refreshes before expiry, single-flight
})
```

With `accessToken` set, `supabase.auth.*` is unavailable: sign-in, sign-out and session state come
from `lifeDaily` instead. `auth.uid()` and `auth.jwt()` keep working in RLS.

## Screens

```tsx
// Sign-in button
<button onClick={() => lifeDaily.signIn({ returnTo: location.pathname })}>Login with Life Daily</button>

// Route /auth/callback
const { returnTo } = await lifeDaily.handleCallback()   // throws LifeDailyAuthError
navigate(returnTo ?? "/")

// Session in React
const session = React.useSyncExternalStore(lifeDaily.subscribe, lifeDaily.getSnapshot)
// session?.user.sub, .email, .app, .app_role

// Sign out
await lifeDaily.signOut()
```

`LifeDailyAuthError.code` is one of `access_denied` (person pressed Cancel), `invalid_state`
(stale or forged callback: offer "Sign in again"), `token_exchange_failed` (its `message` is
readable, e.g. the closed-app refusal), `refresh_failed`. A refresh refused with 400/401/403
signs the person out and notifies `onChange` / `subscribe`.

The person manages their name, password, passkeys, two-step verification and the apps they allowed
at Life Daily Account (`/id/account` on the Life Daily ID site); link to it as "Manage your Life
Daily account".

## Develop

```bash
pnpm install
pnpm test     # vitest
pnpm build    # dist/
```

