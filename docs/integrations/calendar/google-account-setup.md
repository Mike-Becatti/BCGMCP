> For the current five-person setup, use [Connect the family Google calendar](family-google.md). The earlier setup notes below describe development stages.

# Google account connection contract: first inert slice

Status: backend metadata and validators only. No working Google connection flow,
Connect button, consent redirect, callback, token exchange, refresh service,
credential publication, source activation, or permission editor is supplied by
this slice. All existing Google read transports, brokers, runtime, security, PWA,
source bindings, locks and deployment settings are untouched. Unconfigured
connectors remain OFF. Local validation does not establish deployment readiness.

Credentials must stay outside chat. Future client secrets, passwords, access or
refresh tokens, authorization codes, and credential files must never be requested
as chat messages, chat attachments, or model-tool arguments. Operator-controlled
protected backend inputs or a reviewed provider-hosted consent flow must handle
them. This module has no secret-value or credential-value fields and performs no
I/O. It does not access or reuse ChatGPT Google connections.

## Actual interfaces

All five dataclasses below are frozen, slotted, and omit their fields from repr.
They are internal server metadata, not public frontend DTOs or trusted receipts.
There is no dictionary decoder, serializer, network transport, or activation API.
Unknown constructor fields are rejected; arbitrary iterables are not consumed.

```python
OAuthClientProfile(
    flow: OAuthFlow = OAuthFlow.UNSELECTED,
    client_id: str | None = None,
    redirect_uri: str | None = None,
    scopes: tuple[GoogleReadScope, ...] = READ_SCOPES,
)
GoogleAccountMetadata(account_id: UUID, household_id: UUID,
                      provider_account_key: str, account_version: int)
CalendarChoice(account: GoogleAccountMetadata, provider_calendar_id: str,
               label: str, timezone_name: str, access_role: GoogleCalendarRole)
CalendarChoiceBatch(account: GoogleAccountMetadata,
                    choices: tuple[CalendarChoice, ...])
FamilyCalendarAccessDraft(household_id: UUID, account_id: UUID, member_id: UUID,
                          provider_calendar_id: str,
                          level: FamilyCalendarAccess = FamilyCalendarAccess.HIDDEN)
```

`OAuthFlow` has `UNSELECTED`, `WEB_BACKEND`, and `DESKTOP_LOOPBACK`. These describe
possible future client capabilities, not implemented flows. Unselected profiles
must have no client ID or redirect URI. Selected profiles require a public Google
client ID of at most 256 characters in the supported
`<ASCII letters/digits/underscore/hyphen>.apps.googleusercontent.com` form and an
exact redirect URI of at most 2048 characters. Nothing validates that Google
issued this client, accepts the callback, or allows a chosen audience.

The supported redirect subset deliberately accepts only ASCII safe path segments
containing letters, digits, underscore, hyphen and slash, with no doubled slash.
It rejects percent escapes, dot segments, query, fragment, user information,
controls and backslashes. Web metadata requires HTTPS, a lowercase DNS hostname,
and either no explicit port or port 443; IP literals and localhost/local/internal
hosts are rejected. Desktop metadata requires HTTP, exact loopback IP `127.0.0.1`
or `[::1]`, an explicit port in 1..65535 and an explicit path. It does not permit
localhost DNS substitution or open a listener. URLs are retained exactly, not
silently normalized. This is a supported syntax subset, not a claim to accept
every otherwise valid Google redirect URI. A syntactically valid `*.ts.net`
hostname proves neither ownership nor eligibility/reachability. Core must select
the actual client type, hostname and callback architecture before client creation.

`GoogleReadScope` contains exactly `EVENTS` (`calendar.events.readonly`),
`CALENDAR_LIST` (`calendar.calendarlist.readonly`), and optional `OPENID` (`openid`).
The first two use the `https://www.googleapis.com/auth/` prefix and are required
once each. Scope inputs must be an exact tuple of actual enum values, with no
duplicates, minimum two and maximum three. Broad Calendar access, write scopes,
ACL scopes, email/profile and arbitrary strings are rejected. Optional OpenID
metadata does not verify an ID token or Google subject. A future implementation
must validate the actual granted scopes and account identity; partial consent
cannot become a working feature merely by constructing this object.

## Choices and preferences are not permission

Account, household and member IDs must be actual nonzero UUIDs. Versions use the
existing canonical `MAX_BINDING_VERSION` ceiling, 1..2^63-1, and reject booleans or
floats. Account metadata does not create a canonical AccountBinding, prove Google
identity, or prove household membership. Provider account keys and calendar IDs
are nonempty, exact NFC strings of at most 1024 codepoints; labels and timezone
keys are at most 128 codepoints. Controls, Unicode format characters, surrogates,
surrounding whitespace and non-NFC strings reject. Valid Unicode is at most four
UTF-8 bytes per codepoint, bounding these fields to 4096/512 bytes respectively.
No normalization or case folding changes opaque identities. Case-insensitive
account-relative calendar aliases `primary`, `default`, and `last-used` reject.
Different calendars may have the same label; labels never bind a source or grant.

Timezone keys receive only lexical ASCII key validation here. An unknown key can
remain metadata; the later trusted binding must resolve and validate its actual
IANA timezone through the existing public resolver. No database is loaded here.

A choice batch is an exact tuple with zero through 64 choices, one identical
account metadata value, and unique exact provider calendar IDs. It has no cursor,
partial result, completeness/provenance boolean, or account fallback. A future
bounded discovery transport must exhaust all pages before using the batch as a
complete chooser, and fail whole if over its aggregate limits; construction alone
does not establish completeness. This limit does not replace the canonical
registry's aggregate source limit or authorize importing these calendars.

`GoogleCalendarRole` records the documented provider metadata values `owner`,
`writer`, `reader`, `freeBusyReader`, and `writerWithoutPrivateAccess`. Unknown
values reject. These roles describe the upstream account's capability, not Home
permissions, ownership of the Google data, or support by the current agenda API.
In particular, recording a free/busy-only role does not implement Google's
FreeBusy endpoint or establish that the existing events adapter can read it.

`FamilyCalendarAccess` contains `HIDDEN`, `BUSY`, `TITLES`, and `DETAILS`. Each
draft cell defaults to Hidden. An explicit non-Hidden value is only a preference
request: it does not resolve a member/source, grant access, change a Google ACL,
or override a private event. The draft has no role/name selector, private override,
ANY ownership rule, policy mutation, verified marker, or active flag. Identity
owns actual membership checks, account-to-canonical-source mapping, complete
matrix limits, review and compilation into canonical per-source policies.

The intended vocabulary for that future review is:

| Preference | Existing read projection it may request after canonical authorization |
| --- | --- |
| Hidden | No source visibility or event access requested |
| Busy | Free/busy times, all-day state and timezone; no event text |
| Titles | Summary, adding title when available |
| Details | Details, adding description and location when available |

No attendees are exposed by the current projections. Provider-private and
confidential events retain the existing PRIVATE classification; policy may allow
a lower projection or omit an event entirely. No automatic private-to-Busy rule
is introduced. The future Identity bridge, not this enum, must map Titles to
summary and enforce exceptions and actual per-person permissions.

## Intentionally pending shared decisions

Publication-plan metadata was omitted on Chief's explicit handshake pending
Core's trusted producer/refresh architecture. This module does not speculate a
publisher signature. The existing mounted store pins raw bytes by full immutable
SecretReference/version, requires new versions for rotation, and admits at most
1024 distinct pins per instance. The protected registry requires higher
generations for changed bytes. Full source fingerprints and canonical pre/post
credential and publication gates must remain intact. Overwriting a token at the
same version, resetting pins, or introducing a latest-token fallback is not an
implementation shortcut. Base64/protected mounts are not an encrypted vault.

The OAuth audience/client type/callback, protected refresh/client-secret storage,
trusted publisher, expiry/reconsent handling, complete calendar discovery,
canonical setup authority, per-member policies, UI and deployment remain future
work. New Google Personal audience mode's suitability for a shared family app is
unresolved; no mode or OAuth client should be created from this document. External
Testing authorizations for Calendar scopes have a seven-day limit, including
refresh tokens. This is not a sustainable refresh solution by itself.

## Evidence and validation

Source inspected: `https://github.com/Mike-Becatti/BCGMCP.git`, authoritative
default `main` and local revision
`bd46430b783aa3fc8cba6b7c74850733045a19c0`. Only this document, the new
`google_oauth_contracts.py` module and its new focused test module are owned by
this slice. Other source and deployment state are preserved. Final raw hashes,
module origins and revision evidence are retained in an ignored review manifest.

Focused tests run via the approved isolated Calendar Python environment with
socket creation and DNS blocked. They cover exact callback subsets, scope and
input types, Unicode/codepoint/UTF-8 bounds, immutable closed metadata, aliases,
choice completeness limitations, cross-account/duplicate/oversized batches,
default-Hidden preferences, absence of secret/private-override fields, and actual
checkout module origins. There is no actual Python 3.10, Google account, consent,
provider, credential-store, policy-grant or deployed acceptance in this evidence.

Official references:
[Calendar scopes](https://developers.google.com/workspace/calendar/api/auth),
[CalendarList roles](https://developers.google.com/workspace/calendar/api/v3/reference/calendarList),
[web OAuth and redirect validation](https://developers.google.com/identity/protocols/oauth2/web-server),
[desktop loopback flow](https://developers.google.com/identity/protocols/oauth2/native-app),
and [Google audience modes](https://support.google.com/cloud/answer/15549945).
