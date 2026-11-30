# Account management: name, email and password from the console

Locked 2026-11-30. The console is the only place a person manages their account, and it never sends
them to the identity provider's pages. This service is the shim: the console calls `/v1/me*`, and
everything that is specific to the backend (today Keycloak) stays behind one interface here.

## Scope

A signed-in person can change, for their own account only:

| What | Needs | Result |
|---|---|---|
| first and last name | the session | written at once |
| email address | the session and the current password | written, marked unverified, verification mail sent to the new address |
| password | the session and the current password | written; the backend's password policy applies |

The username is not editable, and nothing here touches roles, API tokens or the language preference,
which stays in `PUT /v1/me/preferences`. The subject is always the one of the session: no route takes a
user id, so there is no way to name another account.

## HTTP

| | |
|---|---|
| `GET /v1/me` | gains `firstName`, `lastName`, `emailVerified`; `name` stays the two joined |
| `PATCH /v1/me` | `{firstName?, lastName?}`, at least one, each 1 to 100 characters after trimming, no control characters; answers the updated `/v1/me` |
| `GET /v1/me/account` | what this account can change: `{canChangeName, canChangeEmail, canChangePassword}` |
| `PUT /v1/me/password` | `{currentPassword, newPassword}`; 204 |
| `POST /v1/me/email` | `{email, currentPassword, redirectUri?}`; 202, always the same body |
| `POST /v1/me/email/verification` | `{redirectUri?}`; sends the verification mail again for an unverified address; 202 |

Errors keep the service's `{error, message}` shape. The codes a client acts on: `invalid_name`,
`invalid_email`, `invalid_password` (empty, too long, or equal to the current one),
`invalid_current_password` (400, not 401, so a client does not read it as an expired session),
`password_policy` (400; `message` is the backend's own explanation of the rule that failed),
`password_not_set` (409, an account that signs in through an external identity provider has no
password here), `mail_unavailable` (503), `rate_limited` (429), `account_unavailable` (503, the
backend refused the service's own credentials).

The routes sit behind the same `session` guard as the others: Keycloak access token of a person, no API
token, no service account, and the same CORS list (now with `PATCH`).

## The account store

The handlers use a small interface declared in `internal/server`, in the style of `preferenceStore`:

```go
type accountStore interface {
    Capabilities(ctx, subject) (account.Capabilities, error)
    UpdateName(ctx, subject, firstName, lastName string) error
    ChangePassword(ctx, subject, current, next string) error
    ChangeEmail(ctx, subject, current, email string, link account.Link) error
    ResendVerification(ctx, subject string, link account.Link) error
}
```

`internal/account` holds what the handlers and any backend share: the types and the sentinel errors
(`ErrWrongPassword`, `PolicyError` carrying the backend's text, `ErrNoPassword`, `ErrMailUnavailable`,
`ErrEmailTaken`, `ErrUnavailable`). `internal/keycloak.Accounts` implements the interface and is
registered in `cmd/iam`, the only place that names Keycloak; another backend implements the same five
methods and replaces that line. Operations are whole intentions ("change the password given the current
one") rather than the backend's primitives, so a backend with a different mechanism is not forced into
Keycloak's two-step shape.

### Keycloak implementation

- **Name:** `PUT /admin/realms/{realm}/users/{id}` with the two fields only. Keycloak keeps every
  field a partial body does not mention.
- **Current password:** a `password` grant against this service's own confidential client, with the
  username read from Keycloak by subject, never taken from the request. A 200 is checked for the
  expected `sub`, then the session the grant opened is closed at once with the refresh token, so
  nothing outlives the check. The access token is dropped unread. A 401 or `invalid_grant` is
  `ErrWrongPassword`. This needs `directAccessGrantsEnabled` on that client, which is acceptable
  because the client is confidential and only this service holds its secret; the console's client keeps
  the grant off in every environment but the dev realm.
- **New password:** `PUT .../users/{id}/reset-password` with `temporary: false`. A 400 carries the
  policy violation in `error_description` ("Invalid password: minimum length 8."), which becomes
  `ErrPasswordPolicy` and is shown to the person as it is.
- **Email:** the current password is verified first, so a stolen session alone cannot move the address
  (the address is also the password-reset channel). Then one write sets the new email and
  `emailVerified: false`, and `PUT .../users/{id}/send-verify-email` mails Keycloak's verify-email
  link to the new address, with `client_id` the client the person signed in with (the session's `azp`)
  and the `redirect_uri` the console sent, which must be an origin in `IAM_CORS_ORIGINS` and which
  Keycloak checks again against the client. If the mail cannot be sent, the previous email and its
  verified flag are written back and the answer is `mail_unavailable`: an address is never left
  changed without a mail on its way.
- **Capabilities:** `canChangeName` is always true; `canChangePassword` and `canChangeEmail` need a
  `password` credential on the user, which an account that only ever signed in through an identity
  provider does not have.
- **Cache:** the directory entry of the person is read fresh after a name or email change, so `/v1/me`
  shows it at once on this replica; other replicas follow within `IAM_CACHE_TTL`.

## Security

- **Own account only.** Subject from the verified session; no path or body field names a user.
- **Proof of the password for the sensitive changes.** Password and email need the current password.
  The name does not: it changes nothing a login or a reset depends on.
- **No oracle.** The email route answers `202` with the same body whether the address is free, taken by
  someone else, or the person's own. A conflict is logged and nothing is sent. The wrong-password answer
  is about the caller's own password, nothing else.
- **Rate limit.** Beyond the per-address limit every self-service route already has, the routes that
  check the password share a budget per person (`IAM_ACCOUNT_RATE_LIMIT_PER_MINUTE`, default 5, 0
  disables), so a stolen session cannot be used to guess the password. Keycloak's brute-force detection,
  when the realm turns it on, counts the failed grants as failed logins.
- **Audit.** One INFO line per success, `account changed`, with `subject`, `username`, `change`
  (`name`, `email`, `password`, `email-verification`) and `client`; a refused password logs
  `account change refused`. No password and no address is ever logged.
- **Least privilege.** The service account of the identity service gets `manage-users` on
  `realm-management` besides the three read roles it has. Keycloak offers no narrower realm role: the
  grant also allows creating and deleting users, which this code never does. Fine-grained admin
  permissions are the way to narrow it when the realm moves to them. "What Keycloak needs" in the
  README lists the roles.

## Email verification and the local stack

An address change is proved by the mail, not before it: until the person follows the link the new
address is on the account but unverified, `/v1/me` says `emailVerified: false`, and the console shows
that and offers to send the mail again. Keycloak has no way to hold the old address until the link is
followed without sending the person to its own pages, which is what this design avoids; the password
requirement above is what stops a stolen session from using the window.

The mail link opens a Keycloak page, the one place the backend is visible, because it is a link in an
email: a browser without a session first gets a confirmation page, then "Your account has been updated"
with a link back to the application (the client the person signed in with). The wording of the mail is
the realm's email theme, which must not say an account was created; the platform's `opendatahub` theme
words it in English, Italian and German. `/v1/me` shows the verified address within `IAM_CACHE_TTL` of
the link being followed, since the verification happens outside this service.

Mail needs SMTP on the realm. In production the realm already has it. The local stack
(`opendatahub-platform/deploy/local`) runs Mailpit as the realm's SMTP server; its inbox is at
`http://mail.localhost:8800`, and `deploy/local/keycloak/ensure-account-management.sh` applies the realm
settings to a Keycloak that was imported before them. IAM's own compose does the same, with the inbox on
`http://localhost:8025`. A realm with no SMTP answers `mail_unavailable` and changes nothing.

## What this does not do

- Sign out the person's other sessions or revoke their API tokens on a password change.
- Notify the old address of a change; Keycloak's admin API cannot send an arbitrary mail.
- Check passwords of accounts with a one-time-code requirement: the `password` grant cannot satisfy
  it, so those accounts see `invalid_current_password`.
