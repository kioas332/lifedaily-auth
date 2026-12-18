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
"dependencies": { "@lifedaily/auth": "github:kioas332/lifedaily-auth#main" }
```

pnpm builds it on install (`prepare`). For local work on the SDK itself, point at a checkout
instead: `"@lifedaily/auth": "file:../../lifedaily-auth"`.

Full integration guide: `docs/login-with-life-daily.md` in the Life Daily ID repository.

## Develop

```bash
pnpm install
pnpm test     # vitest
pnpm build    # dist/
```

