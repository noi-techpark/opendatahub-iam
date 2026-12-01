# Open Data Hub identity service

Keycloak stays the identity provider: it logs users in and holds who has which
role. This service adds what Keycloak does not offer:

- **API tokens** users issue for themselves, limited to a subset of their own
  roles, revocable, and always reflecting the owner's current roles.
- **User data** that does not belong in Keycloak (settings, preferences,
  profile; the language is a typed setting of its own), which resource servers can read on demand.

It owns no permission model. A token carries role names; each API keeps
interpreting those names the way it does today.

It is the **only token issuer the APIs know**. An ingress hook asks the
service to resolve whatever credential arrived (Keycloak session, machine
client, API token, nothing) and forwards the request with a JWT this service
signed. Keycloak logs users in and holds role assignments; its tokens never
reach an API.

## Run it

```sh
make up        # Keycloak, Postgres, the service, the edge, the demo APIs
make test      # unit tests
make test-db   # store tests against a throwaway Postgres on a random port
make e2e       # API suite + browser suite against the running stack
make down
```

With rootless podman instead of Docker, see the header of the `Makefile`.

| URL | What |
|---|---|
| http://localhost:4010 | console (sign in as `anna`, `walter` or `bob`; password = username). The console is a demo frontend kept outside this repository for now; without it the service serves `web/README.md` |
| http://localhost:4011 | the edge (nginx `auth_request`) in front of the demo APIs for timeseries, content and parking |
| http://localhost:8180 | Keycloak, realm `noi` (admin console: `admin` / `admin`) |
| http://localhost:8025 | Mailpit, the inbox of every mail Keycloak and this service send, such as an email-change confirmation |

The demo APIs themselves are not published on the host: they accept only JWTs
signed by this service, which callers can obtain through the edge or the token endpoint.

The dev realm (`keycloak/realm-noi-dev.json`) is generated from a partial
export of the real realm by `scripts/gen-realm.py`. It keeps the four API
clients, their roles and the complete `odh-tourism-api` UMA configuration, and
adds the service's two clients and three test users.

Keycloak keeps its dev data inside the container. Recreating that container
re-imports the realm with new user ids, which orphans tokens created before.

## How a token works

```
odh_pat_<16 hex id>_<64 hex secret>
```

The row stores the id, a SHA-256 of the secret, the owner's Keycloak user id
and an allow-list such as:

```json
{ "odh-mobility-v2": ["BDP_A22"], "odh-api-core": ["*"] }
```

On every `resolve` the service reads the owner's roles from Keycloak and keeps
the ones the allow-list permits. `"*"` means every role on that client,
including roles granted later. Nothing is copied into Keycloak.

- A role removed from the owner disappears from the token.
- A role added to the owner is carried only where the list says `"*"`.
- Roles listed under `inheritedRoles` for that client (the `ODH_ROLE_`
  quota tiers) are always carried and cannot be deselected. Names are exact,
  per client; a new tier is added there or it behaves like any data role.
- Only roles on the clients listed in `apiClients` are eligible.
- A disabled or deleted owner invalidates all their tokens.

Sessions are treated the same way: a Keycloak access token is verified, then
the user's roles are re-read from Keycloak rather than taken from the token,
so a role change reaches an open session and an API token with the same
delay. Changes arrive after at most `IAM_CACHE_TTL` (15 s) plus the lifetime
of the JWT the API already holds (`IAM_JWT_TTL`, 60 s).

## The request path

```
client ──(any credential)──▶ ingress ──forward-auth──▶ odh-iam ──▶ Keycloak admin API
                                │◀── 200 + Authorization: Bearer <odh-iam jwt> ──┘
                                └──(that jwt)──▶ API
```

1. The ingress calls `GET /v1/forward-auth/{service}` with the client's
   headers and its service key in `X-Service-Key`. `edge/nginx.conf` is the
   nginx version, the same directives ingress-nginx's `auth-url` and
   `auth-response-headers` annotations generate; Traefik `forwardAuth` and
   Envoy `ext_authz` work the same way.
2. The service resolves the credential: a Keycloak token is verified and the
   user re-read (a token whose subject is the service-account user of the
   client it was issued to resolves to the `client` principal, not a user,
   whatever claims its mappers add); an `odh_pat_` token is looked up, checked and intersected with
   the owner's roles; this service's own JWT is verified and passed through
   unchanged if its audience includes the target; no credential passes through
   as anonymous.
3. It answers 200 with an `Authorization` header holding a JWT for that API's
   audience, or 401. The ingress replaces the client's header and forwards.
4. The API verifies the JWT against this service's JWKS and reads roles from
   it. Discovery and JWKS are at the standard paths, so Spring's
   `issuer-uri`, .NET's `Authority` and `go-oidc` work by changing one URL
   from Keycloak's issuer to `IAM_PUBLIC_URL`.
5. A frontend reads user data with its session through `/v1/me/data`. An API
   that needs it calls `GET /v1/users/{subject}/data/{namespace}` with its
   service key and the JWT's `sub`, and caches the answer.

The JWT mirrors a Keycloak access token (`sub`, `typ`, `preferred_username`,
`email`, `resource_access.<client>.roles`, an optional flat role claim).
`azp` passes through from Keycloak; API tokens use `IAM_KEYCLOAK_CLIENT_ID`
(`odh-iam`). `aud` contains Keycloak's audiences plus the target API's,
de-duplicated with the target last; API tokens carry only the target.
It adds `odh_principal` (`session` for a person, `client` for a machine,
`api_token` for a personal API token; a Keycloak service-account token sent
through the hook or `/v1/resolve` is a `client` and leaves no user row, with the same
subject, username and roles as the JWT `POST /v1/token` issues for that client),
`odh_token_id` and `odh_permissions` for services with `uma`. User data is
never in the JWT. Hook JWTs live 60 s.

Machine clients call `POST /v1/token` with a `client_credentials` form grant
and HTTP Basic or form credentials. Keycloak authenticates them; the service
returns one JWT for all configured services, with their roles and UMA
permissions, no user data, and a default lifetime of five minutes. It can be
sent directly to an API or through the hook. Self-service routes (`/v1/me*`,
`/v1/apis`) refuse service accounts like API tokens: `403 session_required`.

`cmd/demo-api` is a resource server in the three authorization styles the real
APIs use. Its whole integration is `newAPI` and `authenticate`.

An API must not be reachable except through the ingress. The forward-auth
route checks `X-Service-Key`; inside a cluster it should also be restricted
to the ingress by network policy.

Two properties of `auth_request` to know: a rejected credential is answered
by the proxy, not the API, so the edge adds the CORS header a browser needs
on that 401; and any answer from the service other than 2xx, 401 or 403, a
503 while Keycloak is down for instance, becomes a 500 at the edge.

The hook is not tied to the cluster. Browser frontends and scripts send their
credential to the API host and never see this service. A system with its own
backend elsewhere runs the same hook at its own edge (nginx `auth_request`,
Caddy `forward_auth`) against the public host and verifies the same JWKS; it
then needs a caller credential instead of a network policy. See
`docs/architecture.html` for the topologies, the deployment and that case.

`POST /v1/resolve` returns the same resolution as JSON for anything that is
not an ingress: tests, tooling, or an IAP such as Ory Oathkeeper used in place
of the forward-auth endpoint (`bearer_token` authenticator and `hydrator`
mutator pointed at it).

```sh
curl -s localhost:4010/v1/resolve \
  -H 'Authorization: Bearer dev-timeseries-service-key' \
  -H 'Content-Type: application/json' \
  -d '{"token":"odh_pat_…"}'
```

```json
{
  "active": true,
  "principal": { "kind": "api_token", "sub": "…", "username": "anna", "tokenId": "…", "tokenName": "ci" },
  "roles": { "odh-mobility-v2": ["BDP_A22", "ODH_ROLE_PREMIUM"] },
  "jwt": "eyJ…",
  "expiresIn": 60
}
```

### Content API: UMA permissions

Keycloak evaluates UMA only against one of its own access tokens, which never
reach the content API in this topology. For services with `uma` configured,
the service therefore returns `permissions` in the shape of Keycloak's
`response_mode=permissions`, computed from the caller's roles and the client's
UMA configuration, for sessions and API tokens alike. Keycloak's Authorization
tab stays the place where those permissions are edited.

`internal/uma` reproduces only what role-based configurations use: positive
role policies, scope and resource permissions that name their resources, and an
affirmative resource server. Anything else makes `resolve` fail with 503 for
that service rather than evaluate it approximately.

The configuration is read through Keycloak's list endpoints, which need only
`view-authorization`; the single-call export needs a manage role. It is cached
for `IAM_POLICY_TTL` (60 s).

## API

Self-service, with the user's Keycloak access token (audience
`IAM_SESSION_AUDIENCE`). API tokens are refused here, so a token can neither
mint tokens nor read its owner's data.

| | |
|---|---|
| `GET /v1/me` | identity: `id`, `username`, `firstName`, `lastName`, `name` (the two joined), `email`, `emailVerified`, `locale` (the user's language, `null` while unset) |
| `PATCH /v1/me` | `{"firstName"?, "lastName"?}`, at least one, 1 to 100 characters each; answers `/v1/me` |
| `GET /v1/me/account` | what this account may change: `{canChangeName, canChangeEmail, canChangePassword}`; the last two are false for an account that has no password here |
| `PUT /v1/me/password` | `{currentPassword, newPassword}` → 200 `{otherSessionsEnded}`: every other sign-in of the person ends, the current one (the token's `sid`) and the API tokens stay; `invalid_current_password` or the backend's `password_policy` (its own explanation in `message`) are 400 |
| `POST /v1/me/email` | `{email, currentPassword}` → 202 whatever the address's state; changes nothing and mails the new address a signed link to `<IAM_CONSOLE_ORIGIN>/profile/confirm-email`, or the answer is 503 `mail_unavailable` |
| `POST /v1/me/email/confirm` | `{token}` from that link, same person signed in → the updated `/v1/me`; the address is now the account's, verified, and the old one is told; 400 `invalid_token`, 409 `email_taken` |
| `GET` `PUT /v1/me/preferences` | the user's settings, `{"locale": "en" \| "it" \| "de" \| null}`; `PUT` replaces them: the `locale` key is required, a value outside `preferences.locales` or an unknown field is a 400, `null` clears it. Stored here, never written to Keycloak |
| `GET /v1/me/apps` | the tools the user may open, ready to render: `[{id, label, url, icon, description, open}]`, first the open `tools` (`open: true`), then the `apiClients` entries that have a `tool` and on which the user holds a role (`id` is the client id); `icon` a short name or `null`, `description` a map of language tag to text (may be empty) |
| `GET /v1/me/access` | current roles per API client, `[{clientId, label, roles: [{name, inherited}]}]`; only the clients where the user holds a role |
| `GET /v1/apis` | every configured API client a token can be scoped to, `[{clientId, label}]` |
| `GET /v1/me/tokens` | active tokens, with what each carries now |
| `POST /v1/me/tokens` | `{name, grants, expiresInDays?}` → the secret, once |
| `DELETE /v1/me/tokens/{id}` | revoke |
| `GET /v1/me/data` | all namespaces |
| `GET` `PUT` `DELETE /v1/me/data/{namespace}` | one JSON object per namespace, 64 KiB, 32 namespaces; `GET` and `PUT` carry an `ETag` and `PUT` takes `If-Match` / `If-None-Match` (see below) |

For the ingress and resource servers, with a service key:

| | |
|---|---|
| `GET /v1/forward-auth/{service}` | ingress hook, `X-Service-Key` header: 200 + `Authorization` header, or 401 |
| `POST /v1/resolve` | `{token}` → the same resolution as JSON |
| `GET /v1/users/{subject}/data/{namespace}` | one stored JSON object, Bearer service key; 404 if absent |

Machine clients, authenticated by Keycloak:

| | |
|---|---|
| `POST /v1/token` | `client_credentials` form grant → Bearer JWT for all services |

Operators, with a session whose Keycloak token carries `IAM_ADMIN_ROLE` on the
service's own client:

| | |
|---|---|
| `GET /v1/admin/users/{user}/tokens` | active tokens of a user, by Keycloak id or username |
| `DELETE /v1/admin/tokens/{id}` | revoke anyone's token; logged with operator, token and owner |

How these routes work and why is in `docs/account-management.md`.

Browser apps on `IAM_CORS_ORIGINS` may call `/v1/me` and everything under it,
`GET /v1/apis`, and read the discovery document and keys; no other route
answers CORS.

Public: `/.well-known/openid-configuration`, `/.well-known/jwks.json`,
`/healthz` (liveness), `/readyz` (readiness: the database answers).

The self-service, operator and `POST /v1/token` routes are limited to
`IAM_RATE_LIMIT_PER_MINUTE` requests per client address per replica and
answer 429 with `Retry-After` beyond that. The hook and the service-keyed
routes are not limited.

## Configuration

| Variable | Default | |
|---|---|---|
| `IAM_DATABASE_URL` | required | Postgres |
| `IAM_KEYCLOAK_CLIENT_SECRET` | required | secret of `IAM_KEYCLOAK_CLIENT_ID` |
| `IAM_PUBLIC_URL` | `http://localhost:4010` | issuer of the JWTs this service signs |
| `IAM_KEYCLOAK_URL` | `http://localhost:8180` | base URL, including `/auth` where Keycloak uses it |
| `IAM_KEYCLOAK_ISSUER` | derived | `iss` of user tokens, when it differs from the URL above |
| `IAM_KEYCLOAK_REALM` | `noi` | |
| `IAM_KEYCLOAK_CLIENT_ID` | `odh-iam` | service account used to read Keycloak |
| `IAM_SESSION_AUDIENCE` | `odh-iam` | `aud` required on self-service calls |
| `IAM_UI_CLIENT_ID` | `odh-iam-ui` | public client the console logs in with |
| `IAM_SIGNING_KEYS_DIR` | `data/keys` | directory of RSA `*.pem` keys; the one sorting last signs, all are published; one is generated on first start |
| `IAM_CORS_ORIGINS` | empty | comma-separated exact origins (`https://console.example.org`, lower-case, no default port) of browser apps allowed to call `/v1/me*` and the discovery and key documents; empty means no CORS. Bearer tokens only, so no credentials are allowed |
| `IAM_CONFIG` | `config/dev.json` | API clients, inherited roles, services |
| `IAM_CACHE_TTL` | `15s` | user and role cache |
| `IAM_POLICY_TTL` | `60s` | UMA configuration cache |
| `IAM_JWT_TTL` | `60s` | lifetime of hook JWTs |
| `IAM_CLIENT_TOKEN_TTL` | `5m` | lifetime of client credentials JWTs |
| `IAM_ADMIN_ROLE` | `iam-admin` | role on `IAM_KEYCLOAK_CLIENT_ID` that admits a session to the operator routes |
| `IAM_RATE_LIMIT_PER_MINUTE` | `300` | per client address, on the routes that relay credentials or write; `0` disables |
| `IAM_ACCOUNT_RATE_LIMIT_PER_MINUTE` | `5` | per person, on the account routes that check the current password or send the confirmation mail; `0` disables |
| `IAM_SMTP_HOST` | empty | SMTP server for the mails IAM writes (the email change's confirmation and notice). Unset: the email address cannot be changed from the console. When set, the next three are required |
| `IAM_SMTP_FROM` | none | sender, `Open Data Hub <noreply@example.org>` |
| `IAM_EMAIL_CHANGE_SECRET` | none | HMAC key of the confirmation links, at least 32 characters; a secret (the chart reads it from the secret's `emailChangeSecret` key, and `IAM_SMTP_PASSWORD` from `smtpPassword`) |
| `IAM_CONSOLE_ORIGIN` | none | origin of the console, where the link leads (`https://console.example.org`) |
| `IAM_SMTP_PORT` / `IAM_SMTP_TLS` | `587` / `starttls` | `starttls`, `tls` (implicit) or `none` (a local catcher only) |
| `IAM_SMTP_USERNAME` / `IAM_SMTP_PASSWORD` | empty | SMTP credentials, if the server asks; a secret |
| `IAM_EMAIL_CHANGE_TTL` | `24h` | how long a confirmation link works |
| `IAM_HELP_EMAIL` | empty | named in the notice to the old address as where to write when the change was not the person's |
| `IAM_DB_MAX_CONNS` | `10` | connection pool size per replica |
| `IAM_DB_STATEMENT_TIMEOUT` | `5s` | enforced by Postgres on every statement |

`config/dev.json` names each resource server: its audience, the clients whose
roles it sees, an optional flat role claim, and the UMA clients it needs
evaluated. Service keys come from the environment variable named by `keyEnv`.
Any service key can read any user data namespace by subject.

User data is versioned, so a client can write only over what it read. Every
write of every namespace takes the next number of one increasing sequence, so a version is never seen twice, not even after a delete; `GET /v1/me/data/{namespace}` and a
successful `PUT` answer with that count as a strong `ETag` (`"3"`). A `PUT`
may send `If-Match: "3"` (write only if the version is still 3), `If-Match: *`
(only if it exists; a weak `W/"3"` is read as `"3"`) or `If-None-Match: *` (only if it does not exist, to create
without overwriting a document another tab just created). If the condition
does not hold nothing is written and the answer is 412 `precondition_failed`;
the client reads again and decides. A malformed or contradictory header is a
400. A `PUT` without either header still replaces unconditionally and bumps the
version. The check is one SQL statement, so two writers holding the same
version cannot both succeed. CORS allows both headers and exposes `ETag`. The
version is the concurrency token, so a document needs no revision counter of
its own. The console keeps its dashboard in `console.dashboard`: 64 KiB holds
24 widgets of about 2.5 KB each, far above the 0.5 to 1 KB a widget normally
takes, and a larger write is a 413.

`preferences.locales` lists the languages a user may choose, as lower-case
language tags (`"en"`, `"pt-br"`); absent or empty it is `["en", "it", "de"]`,
so a new language is a config change. The chosen language is a column on the
user row, not a `user_data` namespace, which keeps it out of reach of the
free-form `/v1/me/data` API; the database stores any text, the list is
enforced by the service; a stored value that has since left the list reads
as `null`. Tools read it with the user's session from `GET /v1/me` or
`/v1/me/preferences`. Clients lower-case the tag and map a regional variant
(`pt-BR`, `de-AT`) to a configured language (`pt`, `de`) before sending it;
a tool uses `navigator.languages` only as a fallback while the setting is
`null`.

An `apiClients` entry may carry a `tool`, `{label, url, icon}`: the application
behind the API. `label` and `url` (absolute http or https, no credentials) are
required, `icon` is optional (a short lower-case name such as `database`, which
the frontend maps to a glyph). `/v1/me/apps` lists the tool, under its own
label, for users who hold a role on the client; `/v1/me/access` and `/v1/apis`
show the API's `label`. An entry without a tool is an API only.

The top-level `tools` list holds the applications every signed-in user may open,
such as the databrowser and analytics: `{id, label, url, icon, description}`,
with a kebab-case `id` that no API client uses. They need no role. Any tool may
carry `description`, a map of language tag to text that the console shows under
the tool's name.

### Logs, traces, metrics

The service follows the Open Data Hub Go SDK (`opendatahub-go-sdk/tel`):
logs are JSON on stdout, telemetry comes from the same `TELEMETRY_*`
variables the collectors use.

| Variable | Default | |
|---|---|---|
| `LOG_LEVEL` | `INFO` | `DEBUG` also shows the hook's successful answers |
| `SERVICE_NAME` | `odh-iam` | resource name on spans and metrics |
| `TELEMETRY_ENABLED` | `true` | `false` turns tracing and metrics off, as in `docker-compose.yml` |
| `TELEMETRY_TRACE_GRPC_ENDPOINT` | `localhost:4317` | OTLP gRPC collector; the chart points it at Tempo |
| `TELEMETRY_METRICS_ENABLED` | `false` | `request_duration_millis` and `requests_inflight` by route, method and status |

Every call under `/v1/` and `/.well-known/` gets a server span named after
its route, with the incoming `traceparent` honoured, and one access-log line
(`msg=request`: method, path, route, status, `duration_ms`, client). Log
lines written while handling a request carry `trace_id` and `span_id`. Calls
to Keycloak are child spans and propagate the trace. A handler panic is
logged with its stack and answered with a 500 JSON error. Nothing from the
`Authorization` header or a token is ever logged.

### What Keycloak needs

- A confidential client with a service account holding `view-users`,
  `view-clients`, `view-authorization` and `manage-users` on `realm-management`.
  `manage-users` is for the account routes (a person's name, email and
  password) and is the only write the service makes; Keycloak has no
  narrower realm role. The client also has the direct access grant on, which
  is how the current password is checked; it is confidential, so only this
  service can use it.
- SMTP configured on the realm, for the mails Keycloak sends itself (password
  reset). The email change does not use it: IAM mails its own links (see
  `IAM_SMTP_*`). The local stacks run Mailpit for both.
- A public client for the console, with PKCE and an audience mapper adding
  `IAM_SESSION_AUDIENCE` to its access tokens.

## Environments

`deploy/chart/test.yaml` and `prod.yaml` hold the non-secret values of the
two environments (`account.opendatahub.testingmachine.eu` and
`account.opendatahub.com`, Keycloak realm `noi` on the matching `auth.` host,
CORS origins of the apps: the `-v2` hosts in test, for example
`console-v2.opendatahub.testingmachine.eu`). Test terminates TLS at the
ingress: its DNS name is a CNAME of the dev-scw load balancer and the issuer
`letsencrypt-prod` of the namespace `core` answers the HTTP-01 challenge
(`ingress.tlsSecretName`). Secrets are empty
placeholders under `secrets`; `.github/workflows/main.yml` fills them with yq
from the GitHub environment of the same name when it deploys: `main` goes to
test, the `prod` branch to prod.

Each deploy builds the image `ghcr.io/noi-techpark/opendatahub-iam:<commit>`
from `deploy/docker-compose.build.yml` (tagged `unstable` from `main`, `latest`
from `prod`). In test, `IAM_DATABASE_URL` is the key `uri` of the cluster's
service binding Secret `iam-postgres-svcbind` (`database.servicebindName`);
prod has no such Secret and takes it from the environment secret
`IAM_DATABASE_URL`.

Deploys are off until the repository variable `DEPLOY_ENABLED` is `true` and
the `test` and `prod` environments hold their secrets
(`IAM_KEYCLOAK_CLIENT_SECRET`, `IAM_SERVICE_KEY_TIMESERIES`,
`IAM_SERVICE_KEY_CONTENT`, `IAM_SERVICE_KEY_CATALOG`; for test also
`IAM_EMAIL_CHANGE_SECRET`, read only once `IAM_SMTP_HOST` is set, and
`SCW_DEV_ACCESS_KEY_ID` and `SCW_DEV_ACCESS_KEY_SECRET`; for prod also
`IAM_DATABASE_URL`) and the `AWS_KEY_ID` and `AWS_KEY_SECRET` variables.
Until then a push only runs the tests; the image is not built either.

**Upgrade note.** The catalog service is in the chart's default `config`, so
the Deployment now reads `serviceKeyCatalog` from the Secret. A release whose
Secret was created outside the chart must gain that key (at least 16
characters, the value of `IAM_SERVICE_KEY_CATALOG`) before upgrading; without
it the pods cannot start.

## Before production

- **Signing key.** Whoever holds it can assert any identity to every API.
  To rotate it, add a key file whose name sorts later (an ISO date) to the
  directory and deploy; after the longest JWT lifetime (`IAM_CLIENT_TOKEN_TTL`)
  remove the old file and deploy again. Nothing signed in between fails.
- **Password grant.** The dev realm enables it on the console client for the
  test suites. Keep it off elsewhere. The one client that needs it everywhere
  is `odh-iam` itself (confidential), for the current-password check of the
  account routes.
- **Role-based UMA only.** Adding a script, time, user or negative policy to a
  client listed under `uma` stops token access to that API until it is removed
  or support is added.
- **The service is on the critical path** of every authenticated request. It
  must be replicated, and its database must be available on the token path.
- **Claims travel in a header.** `odh_permissions` rides in the JWT; a
  `DataWriter` permission list is ~3 KB. Keep header size limits in mind.
- **Not covered:** provider credentials, the push API's per-client UMA
  policies, quota enforcement.
