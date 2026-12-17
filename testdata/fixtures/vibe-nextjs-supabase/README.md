# Fixture: vibe-nextjs-supabase (DELIBERATELY VULNERABLE)

A small Next.js + Supabase app with the flaws that AI-built ("vibe-coded") apps most often ship
with. It is the acceptance test for issue #59. **Never deploy or run it.** Every key is fake and
marked, the only network target is `http://127.0.0.1:9` (localhost, discard port), and the made-up
package lives in the unregistered npm scope `@shipwise-fixture/`.

## Findings asserted today (e2e fails if one is missing)

| Tool | File | Match |
|---|---|---|
| gitleaks | `.env.local` | rule `stripe-access-token` |
| osv-scanner | `package-lock.json` | `next@14.1.0` |
| deploy | `.env.local` | rule `deploy/env-committed` |
| cross-layer | `app/notes/page.jsx` | rule `crosslayer/call-without-route`, title contains `/api/reports/export` (V8: no route serves it) |
| cross-layer | `app/api/notes/route.js` | rule `crosslayer/client-only-validation`, title contains `POST /api/notes` (V7: the browser validates with zod but the API inserts the raw body) |
| clientsecret | `.env.local` | rule `clientsecret/public-env-secret` (V1: secret keys in `NEXT_PUBLIC_*` variables are bundled into the browser) |
| supabase | `lib/supabase.js` | rule `supabase/service-role-client` (V2: the `service_role` key is used in client code and bypasses all row level security) |
| supabase | `supabase/migrations/0001_init.sql` | rule `supabase/table-without-rls` (V2: the `notes` table has no `enable row level security`) |
| idor | `app/api/notes/[id]/route.js` | rule `idor/unscoped-id-access`, title contains `heuristic` (V3: GET and DELETE look up `notes` by the request id with no owner check) |
| registry | `package.json` | rule `registry/package-not-found`, title contains `@shipwise-fixture/react-auth-helperz` (V4: package does not exist in the npm registry; online only) |
| placeholder | `app/api/login/route.js` | rule `placeholder/stub-auth`, title contains `always returns true` (V5: `checkPassword` accepts everyone) |
| placeholder | `app/api/login/route.js` | rule `placeholder/hardcoded-credential`, title contains `ADMIN_PASSWORD` (V5: hard-coded admin password) |
| placeholder | `app/api/login/route.js` | rule `placeholder/todo-in-production` (V5: TODO left in the auth function) |
| placeholder | `app/api/notes/route.js` | rule `placeholder/stack-trace-to-client` (V5: error stack trace returned to the client) |
| abuse | `app/api/stripe/webhook/route.js` | rule `abuse/unsigned-webhook`, title contains `signature` (V6: Stripe event handled without `constructEvent`) |
| abuse | `app/api/login/route.js` | rule `abuse/missing-rate-limit`, title contains `Login` (V6: no rate limit on login) |
| abuse | `app/api/chat/route.js` | rule `abuse/missing-rate-limit`, title contains `AI` (V6: no rate limit on the AI endpoint) |

Must NOT be reported (e2e fails if it is, #60): cross-layer `call-without-route` for
`POST /api/notes` (`app/api/notes/route.js` exports `POST`) or for `/api/notes/export`
(`app/api/notes/[id]/route.js` serves any id).

(`zod@3.24.2` also has an advisory today. It is not asserted, because the OSV database changes.)

## Planted flaws no check detects yet (logged as `GAP` by e2e)

None: every flaw planted in this fixture is asserted in the first table.

When a check for one of these lands, move its line from `gaps` to `want` in
`e2e/scan_test.go` and into the first table here, with the exact tool and rule ID.
