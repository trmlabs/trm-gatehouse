# Signing people in through an identity provider

People who use the broker's web app can sign in through your company's identity provider instead of a local email and password. Their access then follows their account at the provider: someone removed there can no longer sign in through it, and their role comes from the groups they are in. A separate setting turns local passwords off, so the provider becomes the only way in.

Both are off by default. With nothing set, the broker behaves as before.

Any provider that supports OpenID Connect discovery, the authorization code flow with PKCE, and RS256 or ES256 ID tokens works. Microsoft Entra ID is the worked example below.

## How a sign-in works

1. The login page shows **Log in with single sign-on**. It sends the browser to `/v1/auth/oidc/login`, which redirects to the provider with a fresh `state`, `nonce` and PKCE challenge, and keeps all three in a short-lived, HttpOnly cookie scoped to `/v1/auth/oidc`.
2. The provider sends the browser back to `/v1/auth/oidc/callback`. The broker checks `state` against the cookie, exchanges the code with the PKCE verifier, and verifies the ID token: signature by the provider's published keys (found through discovery), issuer, audience, expiry, not-before, issued-at and `nonce`.
3. The person's groups are mapped to an instance role (below). Someone in none of the mapped groups is refused.
4. The account is found by email, or created. Its role is set from the groups on every sign-in, so a group change takes effect at the next sign-in. A session from a provider sign-in lasts 12 hours, so a session from the provider ends within that window once someone is removed there. Proxy tokens the person minted from that session run to their own expiry (24 hours by default, at most 7 days) unless the account is withdrawn or removed, which revokes them. While local passwords are on, a person who also has a local password can still use it; turn passwords off, or remove the account, to close that path.

The provider is contacted on the first sign-in, not at startup. Discovery is fetched once and kept; while the provider is unreachable, sign-ins fail and are retried no more than every 30 seconds.

## Settings

| Variable | Meaning |
|---|---|
| `AGENT_VAULT_OIDC_ISSUER` | The provider's issuer URL, exactly as its discovery document and ID tokens name it. Must be https. Setting it turns provider sign-in on. |
| `AGENT_VAULT_OIDC_CLIENT_ID` | The application (client) ID registered at the provider. Tokens must name it as their only audience. |
| `AGENT_VAULT_OIDC_CLIENT_SECRET` | The client secret, if the provider requires one for the code exchange. Read at start and removed from the environment. |
| `AGENT_VAULT_OIDC_REDIRECT_URL` | Optional. Defaults to `AGENT_VAULT_ADDR` plus `/v1/auth/oidc/callback`. Must be https, or http on a loopback address for local testing. Its path must be exactly `/v1/auth/oidc/callback` (a proxy that adds a path prefix is not supported), and when `AGENT_VAULT_ADDR` is https it must be on the same host, since the sign-in cookie only returns to that host and path. Register this exact URL at the provider. |
| `AGENT_VAULT_OIDC_SCOPES` | Optional, space or comma separated. Defaults to `openid email profile`. |
| `AGENT_VAULT_OIDC_EMAIL_CLAIM` | Optional. The ID token claim holding the person's email. Defaults to `email`, which also needs `email_verified: true` in the token. Name another claim only if the provider alone sets it (such as a sign-in name on a single-tenant directory); it is then trusted without `email_verified`, though an explicit `false` is still refused. |
| `AGENT_VAULT_OIDC_GROUPS_CLAIM` | Optional. The ID token claim listing the person's groups. Defaults to `groups`. A token without this claim is refused (`oidc_groups_missing`) and changes no account. |
| `AGENT_VAULT_OIDC_OWNER_GROUPS`, `AGENT_VAULT_OIDC_MEMBER_GROUPS`, `AGENT_VAULT_OIDC_NO_ACCESS_GROUPS` | Comma-separated group IDs (or names, which may contain spaces) for each instance role. At least one must be set. A person in several gets the highest: owner, then member, then no-access. |
| `AGENT_VAULT_PASSWORD_SIGN_IN` | Optional, defaults to `true`. `false` turns local passwords off (below). Must be `true` or `false`. |

Any other `AGENT_VAULT_OIDC_*` setting without `AGENT_VAULT_OIDC_ISSUER`, or a value that fails the checks above, stops the broker at startup.

The provider is reached with the same private-address guard as other outbound calls; a provider on a private address needs `AGENT_VAULT_PRIVATE_HOSTS` or `AGENT_VAULT_NETWORK_ALLOWLIST`.

## Turning local passwords off

With `AGENT_VAULT_PASSWORD_SIGN_IN=false`:

- Password login, registration, email verification, forgot and reset password, change password, and accepting an invite as a new account all answer `403` with `password_sign_in_disabled`. Each attempt is logged with `event=auth.password_refused`, the route and the caller's address.
- The login page shows only the single sign-on button.
- The broker refuses to start if provider sign-in is not also configured, so nobody can be locked out by the setting alone.
- On a new instance the first account comes from a provider sign-in, and it must map to the owner role.

Sessions created by a password login before the switch stay valid until they expire. Each person can end theirs with `agent-vault auth sessions revoke`, and removing an account ends all of its sessions.

The command-line `agent-vault auth login` uses a password, so it is refused while passwords are off. Use the web app.

### Break-glass

There is no shared password. If the provider is unavailable for long enough that someone must sign in, an operator with access to the deployment sets `AGENT_VAULT_PASSWORD_SIGN_IN=true` (or removes it) and restarts the broker. An owner who has a local password signs in with it, or resets it by email if mail is configured. Turn the setting back off once the provider is back. Accounts created by a provider sign-in have no local password: password login fails for them and forgot-password sends them no code, even while passwords are on.

## Accounts and roles

- An account is matched by the email from the token, ignoring case. If two accounts differ only by case, the sign-in is refused (`duplicate_email`) until one is removed. An existing account keeps its vault grants; its instance role is overwritten by the group mapping.
- A person whose token lists groups but none that is mapped is refused. If they have an account, its instance role drops to no-access, all its sessions end and every proxy token it minted is revoked. A token with no groups claim at all is refused without touching the account, since that usually means a setup mistake.
- The last owner is never demoted or withdrawn by a sign-in; the broker keeps the owner role and logs `event=auth.oidc_last_owner_kept`. Promote another owner first. The check and the role change run in one database transaction, so it holds across several broker instances and against an owner changing roles in the admin page at the same time.
- Accounts are matched by email, not by the provider's permanent user ID, so do not reuse an email address for a different person without removing the old account first.
- A new account is created active, with the mapped role and no vault grants. Grant vaults to it as usual. The instance's allowed email domains still apply to new accounts; invite-only does not, because group membership is the gate.
- An account that registered but never verified its email is activated by a provider sign-in, and the password chosen at registration is removed first.
- Every sign-in is logged with `event=auth.oidc_sign_in`, the email and role; every refusal with `event=auth.oidc_refused` and a reason code such as `no_role`, `oidc_nonce` or `state_mismatch`.

## Example: Microsoft Entra ID

1. In the Entra admin center, register an application. Under **Authentication**, add a **Web** platform with the redirect URL `https://broker.example.internal/v1/auth/oidc/callback`.
2. Under **Certificates & secrets**, create a client secret and store it in your secrets manager. Pass it to the broker as `AGENT_VAULT_OIDC_CLIENT_SECRET` from there.
3. Under **Token configuration**, add the **groups** claim for the ID token, with **Groups assigned to the application**. Assign the groups that should have access under the enterprise application's **Users and groups**. Limiting the claim to assigned groups keeps the token below Entra's group limit; a token that hits the limit lists no groups and is refused with `oidc_groups_overage`.
4. Set **Assignment required** on the enterprise application, so people outside the assigned groups cannot get a token at all.

Then configure the broker, with your own tenant, client and group IDs:

```bash
AGENT_VAULT_ADDR=https://broker.example.internal
AGENT_VAULT_OIDC_ISSUER=https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0
AGENT_VAULT_OIDC_CLIENT_ID=11111111-1111-1111-1111-111111111111
AGENT_VAULT_OIDC_CLIENT_SECRET=<from your secrets manager>
AGENT_VAULT_OIDC_EMAIL_CLAIM=preferred_username
AGENT_VAULT_OIDC_OWNER_GROUPS=22222222-2222-2222-2222-222222222222
AGENT_VAULT_OIDC_MEMBER_GROUPS=33333333-3333-3333-3333-333333333333
AGENT_VAULT_PASSWORD_SIGN_IN=false
```

Use the tenant-specific issuer, never `common` or `organizations`, so only your tenant's tokens are accepted. Entra puts the user principal name in `preferred_username` by default and sends `email` only as an optional claim without `email_verified`, so the example reads `preferred_username` (the default `email` claim would be refused); with a single-tenant issuer only your own administrators can set it.

Turn `AGENT_VAULT_PASSWORD_SIGN_IN=false` on only after an owner has signed in through Entra once and confirmed the role mapping.
