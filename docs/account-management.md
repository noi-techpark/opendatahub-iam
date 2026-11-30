# Account management: name, email and password from the console

Locked 2026-11-30. The console is the only place a person manages their account, and it never sends
them to the identity provider's pages. This service is the shim: the console calls `/v1/me*`, and
everything that is specific to the backend (today Keycloak) stays behind one interface here.

## Scope

A signed-in person can change, for their own account only:

| What | Needs | Result |
|---|---|---|
| first and last name | the session | written at once |
| email address | the session and the current password, then the link mailed to the new address | the account keeps its address until the link is followed; then it is written as verified and the old address is told |
| password | the session and the current password | written; the backend's password policy applies; every other sign-in of the person ends |

The username is not editable, and nothing here touches roles, API tokens or the language preference,
which stays in `PUT /v1/me/preferences`. The subject is always the one of the session: no route takes a
user id, so there is no way to name another account.

## HTTP

| | |
|---|---|
| `GET /v1/me` | gains `firstName`, `lastName`, `emailVerified`; `name` stays the two joined |
| `PATCH /v1/me` | `{firstName?, lastName?}`, at least one, each 1 to 100 characters after trimming, no control characters; answers the updated `/v1/me` |
| `GET /v1/me/account` | what this account can change: `{canChangeName, canChangeEmail, canChangePassword}` |
| `PUT /v1/me/password` | `{currentPassword, newPassword}`; 200 `{otherSessionsEnded}`, true when the person's other sign-ins were ended |
| `POST /v1/me/email` | `{email, currentPassword}`; changes nothing; 202, always the same body, after a confirmation link was mailed to the new address |
| `POST /v1/me/email/confirm` | `{token}` from that link, signed in as the same person; 200 with the updated `/v1/me` |

Re-sending needs no route of its own: the account holds no pending change, so a person who lost the
mail asks for the change again, with the password. The earlier `POST /v1/me/email/verification` is gone.

Errors keep the service's `{error, message}` shape. The codes a client acts on: `invalid_name`,
`invalid_email`, `invalid_password` (empty, too long, or equal to the current one),
`invalid_current_password` (400, not 401, so a client does not read it as an expired session),
`invalid_token` (400, the link is malformed, expired, already used, made for another account, or the account's
address changed since: one answer for all of them), `email_taken` (409, only on confirm, where the caller has proved
they hold the address),
`password_policy` (400; `message` is the backend's own explanation of the rule that failed),
`password_not_set` (409, an account that signs in through an external identity provider has no
password here), `mail_unavailable` (503, also when mail is not configured), `rate_limited` (429), `account_unavailable` (503, the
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
    EndOtherSessions(ctx, subject, keepSession string) (int, error)
    CheckPassword(ctx, subject, current string) error
    EmailInUse(ctx, email, exceptSubject string) (bool, error)
    SetVerifiedEmail(ctx, subject, email string) error
}
```

`internal/account` holds what the handlers and any backend share: the types and the sentinel errors
(`ErrWrongPassword`, `PolicyError` carrying the backend's text, `ErrNoPassword`, `ErrMailUnavailable`,
`ErrEmailTaken`, `ErrUnavailable`). `internal/keycloak.Accounts` implements the interface and is
registered in `cmd/iam`, the only place that names Keycloak; another backend implements the same
methods and replaces that line. The email change itself is not the backend's: the proof by mail is IAM's
(`internal/emailchange` for the token, `internal/mail` for the mailer and the texts), and the backend is
asked only for the primitives it owns: check a password, say whether an address is held by another
account, write an address as verified. Operations are whole intentions ("change the password given the current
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
- **Other sessions:** `GET .../users/{id}/sessions` lists the person's online sessions and
  `DELETE .../sessions/{id}` ends each one but the session of the caller. The caller's session is the
  `sid` claim of the access token the console sent (Keycloak puts it in every access token of its
  `basic` scope); a token without it ends nothing and the answer says so (`otherSessionsEnded: false`),
  because ending "all but the current one" without knowing which one is current would sign the person
  out here too. Ending a session invalidates its refresh token, so the other browser is signed out the
  next time it refreshes; an access token it already holds lives out its short lifetime, which IAM does
  not shorten because it checks signatures, not sessions. Offline sessions are not touched: the console
  asks for none.
- **API tokens** are IAM's own, not Keycloak's, and are kept. The page says so after a change.
- **Email lookup and write:** `GET .../users?email=…&exact=true` says whether another account holds the
  address; `PUT .../users/{id}` with `email` and `emailVerified: true` writes it, a 409 being
  `ErrEmailTaken`. Keycloak sends no mail for an email change any more.
- **Capabilities:** `canChangeName` is always true; `canChangePassword` and `canChangeEmail` need a
  `password` credential on the user, which an account that only ever signed in through an identity
  provider does not have.
- **Cache:** the directory entry of the person is read fresh after a name or email change, so `/v1/me`
  shows it at once on this replica; other replicas follow within `IAM_CACHE_TTL`.

## Security

- **Own account only.** Subject from the verified session; no path or body field names a user.
- **Proof of the password for the sensitive changes.** Password and email need the current password.
  The name does not: it changes nothing a login or a reset depends on.
- **No oracle.** `POST /v1/me/email` answers `202` with the same body whether the address is free, taken by
  someone else, or the person's own. A conflict is logged and nothing is sent. The wrong-password answer
  is about the caller's own password, nothing else. A mail that cannot be sent is `mail_unavailable`,
  which depends on the mail server, not on the address. A request that sends no mail returns faster than
  one that does; the route needs the session and the password and shares the per-person budget, which
  is what bounds anyone probing it.
- **The address changes only after proof.** The link goes to the new address, so following it proves
  the person reads that mailbox; a stolen session with the password can start a change but not finish
  it, and the old address is told when it is finished.
- **Rate limit.** Beyond the per-address limit every self-service route already has, the routes that
  check the password share a budget per person (`IAM_ACCOUNT_RATE_LIMIT_PER_MINUTE`, default 5, 0
  disables), so a stolen session cannot be used to guess the password. Keycloak's brute-force detection,
  when the realm turns it on, counts the failed grants as failed logins.
- **Audit.** One INFO line per success, `account changed`, with `subject`, `username`, `change`
  (`name`, `email-confirmation-sent`, `email`, `password`) and `client`. A password change also carries
  `sessionsEnded`, and the confirmation the token's `jti`. A refused password logs
  `account change refused`. No password, token or address is logged by this service; the SMTP server's own
  reply to a refused delivery is logged on failure and may name the recipient.
- **Least privilege.** The service account of the identity service gets `manage-users` on
  `realm-management` besides the three read roles it has. Keycloak offers no narrower realm role: the
  grant also allows creating and deleting users, which this code never does. Fine-grained admin
  permissions are the way to narrow it when the realm moves to them. "What Keycloak needs" in the
  README lists the roles.

## Email change

1. `POST /v1/me/email` checks the password, reads the account fresh, and stops quietly (logged) when the
   address is the current one and verified, or is held by another account. Otherwise it mails the new
   address a link and answers 202.
2. The link is `<IAM_CONSOLE_ORIGIN>/profile/confirm-email?token=…`. The token is a JWT signed with
   HMAC-SHA256 and `IAM_EMAIL_CHANGE_SECRET` (at least 32 bytes), audience `odh-iam/email-change`, valid
   `IAM_EMAIL_CHANGE_TTL` (default 24 h). Claims: `sub` (the account), `new` (the address), `cur` (a keyed
   hash of the account's current address and its verified flag, so the old address is not printed in a
   mail to the new one), `iat`, `exp`, and `jti`, a random nonce. Binding to `cur` is what makes the link
   single use: once the change is applied the account's address no longer matches, so a replay is
   `invalid_token`. It also voids a link when the address was changed by another route in between.
3. The console opens the link; a person without a session signs in first and comes back to the same
   URL. `POST /v1/me/email/confirm` with the token accepts it only for the same subject, then rechecks
   `cur`, writes the address as verified through the account store (an address taken in the meantime is
   `email_taken`), refreshes the cached identity, and mails the old address a notice that names the new
   address. A failed notice is logged and does not undo the change, which is done and was proved.
   The same address, unverified, can be confirmed the same way to verify it; no notice goes then.

Mail is a small `mail.Mailer` interface (`Send(ctx, Message)`) with an SMTP implementation:
`IAM_SMTP_HOST`, `IAM_SMTP_PORT` (default 587), `IAM_SMTP_FROM`, `IAM_SMTP_TLS` (`starttls` default, `tls`
or `none`), and optionally `IAM_SMTP_USERNAME` / `IAM_SMTP_PASSWORD`; neither the password nor the token
is ever logged. Each mail is `multipart/alternative`, text and HTML from one text per language (en, it,
de), chosen by the person's stored language and `en` when there is none. `IAM_HELP_EMAIL`, if set, is
named in the notice as where to write when the change was not the person's.

The settings are all or none: with `IAM_SMTP_HOST` unset the email routes answer `mail_unavailable` and
`canChangeEmail` is false, so the console hides the form; with it set, `IAM_SMTP_FROM`,
`IAM_EMAIL_CHANGE_SECRET` and `IAM_CONSOLE_ORIGIN` are required and startup fails without them.

Keycloak keeps its own mail for what it still does itself: password reset, and the verification mail of
a registration when the realm asks for one. The platform's `opendatahub` email theme existed only to
reword the verification mail so that it did not say an account was created, which mattered while an
email change used it. That mail now belongs to registration alone, where Keycloak's default wording
("someone created an account") is right, so the theme and the realm's `emailTheme` setting are removed;
the login theme stays. The local stack runs Mailpit (`http://mail.localhost:8800`; IAM's own compose on
`http://localhost:8025`) as the SMTP server both of the realm and of IAM.

## What this does not do

- Revoke API tokens on a password change; the console says they still work and where to revoke them.
- End sessions on a name or email change; only the password change does.
- Shorten an access token a signed-out browser already holds.
- Keep a pending change on the account: nothing is stored until the link is followed.
- Check passwords of accounts with a one-time-code requirement: the `password` grant cannot satisfy
  it, so those accounts see `invalid_current_password`.
