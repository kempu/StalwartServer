# Stalwart Server, patched build

[Stalwart](https://github.com/stalwartlabs/stalwart) at an exact upstream release, with a small
set of patches applied, built into the container image this repository's owner runs. It is
published because the server is AGPL-3.0: anyone who uses it over the network is entitled to
its complete source, and this repository — the upstream pin, every patch and the build — is that
source.

Nothing else lives here. There is no configuration, no deployment and no data.

## What is patched, and why

The first two patches are about search on a **PostgreSQL** data store, where Stalwart answers
every full-text query with Postgres's own `tsvector` search. Each was measured against upstream's
image before it was written, with the harness below. The third is about where spam is delivered,
and the fourth about which mail is said to have an attachment. The fifth and sixth are about
authentication: an OIDC directory that outlives its identity provider being down, and errors that
never log a credential. The seventh is about who may subscribe to a collection someone shared. `0024` to `0026`
are about the scheduling mail the server sends: a copy kept in Sent, an invitation for a guest an
attendee adds, and meeting notes written as rich text. `0028` is too: the meeting link, for guests
whose calendar does not read where the server writes it. `0027` puts the deployment's own brand,
Work Suite, on what the server sends and shows in place of the vendor's. `0029` is about whose
accounts a signed-in person can find, and `0030` about whose replies the spam filter trusts.
`0040` to `0048` are security fixes about what one person can reach, change or pass on of another's:
some from upstream's 0.16 branch after 0.16.27, some from its 1.x releases, and `0048` this
repository's own. `0060` to `0067` close holes in what a stranger's mail, or a user's own filter,
can make the server do, and set the TLS it offers.
`0008` to `0023` are security fixes upstream made after 0.16.27, the last 0.16 release, in its
1.x releases (v1.0.0 to v1.2.1), which change the database layout and so cannot simply be run
instead: each is upstream's fix adapted to 0.16.27, and its commit message names the release it
comes from. Each patch's commit message says what it changes.

| Patch | Upstream behaviour | Patched |
| --- | --- | --- |
| [`0001`](patches/0001-postgres-split-unstemmed-fields.patch) | Postgres keeps an e-mail address, a host name and a hyphenated word as one token, so an address field matched only its whole value: searching a sender's domain, subdomain or hyphenated domain — or a calendar attendee's domain — found nothing. | Fields indexed without a language are split on punctuation when indexed and when queried, which is what Stalwart's internal search engine does for them. The query also matches the unsplit form, so rows indexed before the patch keep matching until a reindex rewrites them. |
| [`0002`](patches/0002-subject-index-keeps-tag-words.patch) | The subject was indexed without its leading `[tags]` and reply prefixes, so a word inside `[Ticket ID: 4711]` could not be found, and a word only in the tag not at all. | The subject is indexed as its thread name followed by what was removed. Sorting by subject is unchanged. |
| [`0003`](patches/0003-ingest-keeps-notjunk-in-inbox.patch) | A message the spam filter classified as spam is re-routed to Junk whenever it is headed for the Inbox. A message the account's Sieve script files with `fileinto` is delivered as ham, but one it keeps (`keep`, or the implicit keep) is not: a script that marks a sender an organisation trusts with `addflag "$notjunk"` and keeps the message still sees it land in Junk. | A message the account's own Sieve script marked `$notjunk` stays in the Inbox. Every other spam message bound for the Inbox still goes to Junk. A sender cannot set a keyword; only the account's script can. |
| [`0004`](patches/0004-has-attachment-skips-embedded-pictures.patch) | `hasAttachment` was true for every non-text part, so a message whose only extra part is a picture its HTML shows through a Content-ID (a signature logo in a `multipart/related`) said it had an attachment, and appeared under the `hasAttachment` filter. | A part with a Content-ID, not marked `attachment`, that the HTML body refers to as `cid:` is part of the body, as RFC 8621 allows. A real attachment, a picture the HTML does not show, and an attached message still count. Ingest and Email/parse decide it in one place. |
| [`0005`](patches/0005-oidc-directory-retries-discovery.patch) | An OIDC directory fetches its identity provider's discovery document and keys when it is built, retrying for 30 seconds while the provider cannot be reached, which holds up the server's start and each registry reload that rebuilds the directories. Then it gives up for good: the directory stands in as unavailable, every Bearer token for it is rejected until a restart, and a reload that hit the failure is not applied. | The directory is always built, after one attempt and without waiting. While its provider cannot be reached it rejects every token as an authentication error (not a failed login, so no ban counts it), and retries discovery when a token arrives, at most once per 10 to 30 seconds and by one caller at a time, without making anyone wait for an attempt in flight. Once discovery succeeds it verifies tokens exactly as upstream. `/api/discover` answers 503 for such a domain rather than the server's own metadata. |
| [`0006`](patches/0006-auth-errors-omit-credentials.patch) | An authentication error logged the credential it rejected: a whole Bearer or refresh token that did not decode, the value of an `Authorization` header with an unknown scheme or an undecodable Basic header, a stored password (plaintext for an LDAP or SQL directory that stores them so) or hash that could not be verified, and a TOTP URI with its secret. | Each error says what failed without the value. The trace-level raw protocol events, which record the wire by design, are unchanged. |
| [`0007`](patches/0007-sharee-chooses-calendar-and-address-book-subscription.patch) | A person a calendar or address book was shared with could not subscribe or unsubscribe it (`forbidden`) unless they could also modify the collection itself, so a view-only share could never be removed; a shared mailbox allowed it. And a shared calendar read as subscribed before the person chose, because it showed the owner's own setting, so every calendar a person was given, including one added later, joined their app by itself. | A change to `isSubscribed` alone needs read access, as for a mailbox, and writes only the requester's own entry; every other change still needs the right to modify the collection. A sharee's calendar subscription is their own, off until they subscribe, as a shared mailbox's and address book's already were. |
| [`0008`](patches/0008-autoconfig-never-reflects-the-address.patch) | The unauthenticated client-configuration endpoints (autoconfig, autodiscover) wrote the address the request named into their XML response unescaped, on the server's own origin: a link carrying markup was a reflected cross-site script against the web admin. | The address is parsed as one; autoconfig writes only its domain, autodiscover refuses an invalid one and escapes what it writes, and every such response is sent with `nosniff` and a sandboxing `Content-Security-Policy`. (v1.0.0) |
| [`0009`](patches/0009-data-store-file-owner-only.patch) | The data store settings file, which holds the database password, was written with the process umask, usually readable by every local user. | It is written with mode `0600`, an existing file included. (v1.0.1) |
| [`0010`](patches/0010-oauth-sign-in-refuses-app-passwords.patch) | The OAuth sign-in page and device-code approval accepted an app password or API key, and issued a session with the account's full permissions and no second factor. | Only the account's password signs in there. (v1.0.2) |
| [`0011`](patches/0011-upload-requires-account-access.patch) | `POST /jmap/upload/{accountId}/` stored the upload for any account id, so any user could fill any other account's upload quota. | The caller must be the account, a member of it, hold the impersonate permission, or have been shared something by it. **Deviates from upstream**, which requires membership and so refuses a sharee too: clients upload an attachment to an event in a shared calendar, or a draft in a shared mailbox, into the owner's account. A sharee can still use the sharer's upload quota. (v1.0.2) |
| [`0012`](patches/0012-imap-rename-refuses-own-subtree.patch) | IMAP `RENAME A A/B/C` made a mailbox a child of its own descendant, a loop that corrupts the folder tree, also for a sharee with the right to rename. | Refused with `NO [CANNOT]`. (v1.0.2) |
| [`0013`](patches/0013-destroy-account-removes-spam-samples.patch) | Destroying an account left its spam training samples, each with a copy of a message, until they expired. | They are removed with the account. (v1.0.2) |
| [`0014`](patches/0014-default-role-edit-invalidates-tokens.patch) | Editing a default role, or a role nested in one, left the cached access tokens of every account using the default roles as they were, a removed permission included. | Every cached token is dropped when a default role changes. (v1.0.3) |
| [`0015`](patches/0015-dav-file-download-sandboxed.patch) | A file downloaded from `/dav/file/` was served with its uploaded media type alone, so an HTML or SVG file someone shared ran its scripts on the server's origin. | Files are served with `nosniff` and a sandboxing `Content-Security-Policy`. (v1.1.1) |
| [`0016`](patches/0016-imap-tokens-count-toward-request-size.patch) | The IMAP and ManageSieve parser did not count empty quoted strings and counted one byte per punctuation token, so a request of `""` or `(` floods, before login, could exhaust memory. | Every token counts its bytes and its size in memory toward the request limit. (v1.1.1) |
| [`0017`](patches/0017-ipv6-bans-by-prefix.patch) | Rate limits and auto-bans counted an IPv6 address by all 128 bits, so a host stepped past them by changing its address; a network blocked at runtime, and a repeated ban of an address whose ban had expired, took effect only after a reload; a login's failure counter banned whichever source tripped it for the full period. | IPv6 is counted and banned by its /64; runtime blocks and repeated bans apply at once; a login-counter trip bans only that address, for what remains of the counter's period. (v1.2.0) |
| [`0018`](patches/0018-role-grant-checks-parent-roles.patch) | Creating or changing a role checked only the permissions it lists itself, so a role manager could grant any permission by making the role inherit from a role that holds it. | The caller must hold everything the role grants through its whole inheritance chain. (v1.2.0) |
| [`0019`](patches/0019-sessions-end-on-credential-change.patch) | An open IMAP, POP3, ManageSieve, JMAP WebSocket or EventSource session kept the access it signed in with after the password changed, its app password was removed or a permission was taken away. | Such a session ends; a WebSocket runs every request with the account's current permissions. Nothing else ends one: not the account's token leaving the cache, not the expiry of the Bearer JWT or OAuth token it presented, not a store failure. (v1.2.0) |
| [`0020`](patches/0020-push-error-body-limited.patch) | A push endpoint's error response was read whole before being cut to the 1 KiB that is logged, and the endpoint is the subscriber's choice. | At most 1 KiB is read. (v1.2.0) |
| [`0021`](patches/0021-credential-set-own-type-only.patch) | `x:AppPassword/set` and `x:ApiKey/set` updated or destroyed any credential by id, so an app password or API key could change the account password or remove its TOTP. | Each reaches only credentials of its own type. (v1.2.1) |
| [`0022`](patches/0022-mailbox-share-patch-needs-share-right.patch) | `Mailbox/set` required the share right for `shareWith` but not for a pointer patch into it, so a sharee without `mayShare` could change a mailbox's permissions. | Both need the share right. Only a sharee is asked: the owner, a member, and an impersonating administrator or service are not. (v1.2.1) |
| [`0023`](patches/0023-imap-crlf-strings-as-literals.patch) | A mailbox name or other IMAP string holding CR or LF was sent as a quoted string, so a shared mailbox's name could inject response lines into another user's session. | Such a string is sent as a literal. (v1.2.1) |
| [`0024`](patches/0024-scheduling-mail-kept-in-sent.patch) | The server writes and sends every scheduling email itself (an invitation, an update, a cancellation, an attendee's accept or decline), straight to the outgoing queue, and keeps no copy: nobody could see in their Sent folder what had been sent in their name. | Each scheduling message is also filed, read, in the Sent mailbox of the account it was sent from, once for all the recipients it reached, addressed to them. The copy carries no RSVP buttons, which are links that answer as one recipient. Filing the copy never fails the delivery task, which would send everyone the message again. |
| [`0025`](patches/0025-attendee-added-guests-are-invited.patch) | A guest an attendee added to a meeting someone else organizes was kept on the attendee's copy and sent nothing: RFC 6638 gives an attendee no way to invite. | Those guests are sent the organizer's invitation (ORGANIZER unchanged), from the attendee, as a mail program forwards a meeting. A guest already on the meeting, the organizer and a delegate are not; the attendee's own reminders are not part of it; the reply to the organizer is unchanged. |
| [`0026`](patches/0026-rich-text-meeting-notes-reach-guests.patch) | A client that writes an event's notes as rich text (`descriptionContentType: "text/html"`) stores them as an RFC 9073 `STYLED-DESCRIPTION` with no `DESCRIPTION`. The scheduling messages carried that alone, which most mail programs (Gmail, Outlook) do not read, so guests never saw the notes, and the email's Description line was empty. A change to it was not a change at all: an organizer who edited only the notes sent nothing. | A notes edit sends the guests an update (without bumping `SEQUENCE`, as for `DESCRIPTION`). Every invitation, update and cancellation the organizer sends for such an event also carries the notes as a plain-text `DESCRIPTION`, marked `DERIVED`, and the email shows them. The stored event is unchanged; an attendee's own notes stay theirs and send nothing, as before. |
| [`0027`](patches/0027-work-suite-branding-on-what-the-server-sends.patch) | Without the enterprise feature no logo can be configured, so every scheduling and reminder email carried the vendor's built-in logo, and the RSVP and sign-in pages drew it too. Calendar objects named the vendor in `PRODID`; the reminder footer pointed at a self-service portal this deployment does not have; IMAP, POP3, ManageSieve and SMTP greetings, implementation names, auth realms, the autoconfig provider name and the outbound User-Agent named the vendor. | The Work Suite wordmark (`resources/brand/`, drawn from the deployment's brand source) is the logo in every email and on both pages, in its brand blue; the pages' error boxes keep the red of their error text. `PRODID` is `-//Kempu//Work Suite//EN`. The reminder footer says the email comes from the event's email reminder and that removing the reminder stops it, in every language. The client-facing names say Work Suite, or nothing. The `Received` trace header is unchanged: a client matches its exact text. |
| [`0028`](patches/0028-meeting-link-reaches-every-calendar.patch) | A JMAP client keeps an event's video-call link in `virtualLocations`, which is written as an RFC 7986 `CONFERENCE`, and the scheduling messages carried it as that alone, without the `VALUE=URI` the RFC requires. Google Calendar, Outlook and Apple Calendar read no `CONFERENCE`: a guest on one of them got the invitation, and an event without the link. | Every invitation and update the organizer sends also carries each link as a line of its `DESCRIPTION` (`<label>: <uri>`), after the notes. Where the notes are only a `STYLED-DESCRIPTION`, or there are none, that `DESCRIPTION` is marked `DERIVED` (see `0026`), which this server's own JMAP view ignores, so an attendee here does not get the link twice; a `DESCRIPTION` of the organizer's own gets the links appended. A link already in the notes is not repeated. Every `CONFERENCE` gets `VALUE=URI`. The stored event is unchanged; a cancellation carries no link. |
| [`0029`](patches/0029-directory-shows-the-own-organisation.patch) | Without tenants, which are an enterprise feature, the server treats the accounts of all the domains it hosts as one directory, and every JMAP, DAV and IMAP lookup answers from it. | A person sees the accounts on their own organisation's domains, and those something is shared with, in either direction. Every other account answers exactly as one that does not exist. An organisation's domains are those of the person's own addresses, of the addresses of the groups they are a member of, and of the other members of those groups, so **an organisation with several domains needs one group that all its people are members of**. An administrator, and any holder of `sysAccountQuery` or `impersonate`, still sees every account, and a tenant's accounts still see their tenant. A share with someone in another organisation keeps working and can be changed or removed, but only an administrator can make a new one. |
| [`0030`](patches/0030-trusted-reply-needs-authenticated-sender.patch) | A message the spam filter classified as spam stayed in the Inbox, and was kept as a sample of good mail to train the filter with, when it answered something the recipient had sent. Whether it does is read from a Message-ID and a subject in its own headers, which any sender can write. | The sender must be authenticated too, by a DMARC pass or by signing in to submit the message, as was already required of a sender in the recipient's contacts. Any other reply is delivered as the filter classified it, and nothing is learned from it. |
| [`0040`](patches/0040-push-refuses-internal-destinations.patch) | A push subscription's address was checked as text when the subscription was made. A host name that leads to an address inside the network was accepted, and the server posted to it, so any user could have it send requests to internal services. | A push connects only to a public address, decided on what the name resolves to when the connection is made, and never through a proxy from the environment. `url` is 2.5.9, which no longer recurses without end on a nested `blob:` address (RUSTSEC-2026-0592). (v0.16 branch) |
| [`0041`](patches/0041-shared-items-need-a-shared-container.patch) | Calendars and their events are numbered apart, and so are address books and contacts. Sharing a calendar also shared whichever event of the account happened to have the calendar's number, in a calendar that was not shared. | An event or contact is shared through the calendar or address book it is in. **Deviates from upstream**, which drops the comparison altogether: a file has grants of its own and is still found by them. |
| [`0042`](patches/0042-dav-answers-only-what-may-be-read.patch) | A conditional `PUT` refused with 412 returned the current item when asked to (`Prefer: return=representation`), also to someone who may write it and not read it. The `acl-principal-prop-set`, `sync-collection`, `expand-property` and `principal-match` reports listed a collection, or who it is shared with, for a credential without the permission a `PROPFIND` needs. | The item is returned only to someone who may read it, and the reports ask for the permission `PROPFIND` asks for. (v1.2.2, v1.3.0) |
| [`0043`](patches/0043-dav-multiget-answers-an-item-once.patch) | A multiget returned an item as often as the request repeated its address, so a small request could make the server read and send one large item thousands of times. | An item is answered once. (v1.2.3) |
| [`0044`](patches/0044-sharees-grant-only-rights-they-hold.patch) | Someone a mailbox, calendar, address book or folder was shared with, with the right to share it on, could grant any right, to themselves too: to write or delete where they may only read. | They grant only what they hold, over JMAP, WebDAV and IMAP. What a person already has is not granted again by leaving it as it is. **Goes further than upstream's 0.16 fix**, which covers mailboxes only. (v0.16 branch) |
| [`0045`](patches/0045-itip-sender-from-the-envelope.patch) | A calendar message from another local account was believed to come from the address in its `From` header, which is the sender's to write: any user could cancel or change a meeting in a colleague's calendar in the organizer's name. | For mail submitted here the sender is the envelope address, which the server checks against the account. Mail from outside is still judged by its DMARC-checked `From`. (v0.16 branch) |
| [`0046`](patches/0046-file-folder-rights.patch) | `FileNode/set` did not look at the folder's rights: anyone a folder was shared with, to read only, could create in it and move files into it. A WebDAV copy or move asked for the right to rename the folder instead of the right to add to it, and an overwrite asked for the right to delete the folder replaced and not what was in it. | Creating in a folder, or moving into it, needs the right to add to it, moving out of it the right to remove from it, and an overwrite the right to delete all it replaces. (v0.16 branch, v1.0.0) |
| [`0047`](patches/0047-recurrence-text-is-bounded.patch) | The recurrence line of a scheduling email listed every hour with every minute of the rule, repeats included, so an invitation with a long rule could make the server write gigabytes. | Each value is listed once and one that cannot occur not at all. (v0.16 branch) |
| [`0048`](patches/0048-device-grant-registered-clients-only.patch) | A device sign-in was open to any client id: one that had registered itself without signing in, or none that was ever registered. The person approving sees only a code, and the client received a token for the whole account. | Only a client an administrator registered may start one (`unauthorized_client`), and one with a secret must present it to get the token. |
| [`0060`](patches/0060-unauthenticated-mail-needs-one-valid-author.patch) | DMARC was checked for whatever domain the parser made of the `From` header. A malformed address (a control character or a second `@` inside it) was read as another domain than the one a mail program shows, so a sender passed DMARC for their own domain while showing someone else's. A message with several author domains, or none, was not checked at all. | Where DMARC is verified and the sender is not signed in, a message whose `From` names no author, an invalid one, or authors on more than one domain is refused with `550 5.7.1`. |
| [`0061`](patches/0061-incoming-report-analysis-is-bounded.patch) | A DMARC, TLS or ARF report sent to an analysed address was parsed on the mail server's own threads, with no limit on how many waited, how many entries one held or how many search keys it produced: a few small compressed reports from anyone exhausted memory. | One report is analysed at a time, off those threads; at most 128 MiB of reports wait, and beyond that the sender is told to try later (`451`). Entries, recipients, archive members, search keys and logged entries are capped. |
| [`0062`](patches/0062-control-characters-never-reach-smtp-or-headers.patch) | A line break encoded in a delivery-notification parameter (`ENVID`, `ORCPT`), or in the address of a Sieve `redirect` or `notify`, was written as a line break into the SMTP conversation with the next server, or into the headers of the notification. | Such a parameter or address is refused where it arrives, and the client that writes `MAIL FROM` and `RCPT TO` refuses it too. |
| [`0063`](patches/0063-sieve-scripts-have-a-work-budget.patch) | A user's Sieve script was limited in the number of instructions, not in what one costs: a regular expression with backtracking, a `*?*?…` match or a replacement that grows a variable kept a thread busy for minutes per message. A `notify` by mail did not count as an outgoing message. Vacation replies and notifications also answered automated mail (`Auto-Submitted`), a header the engine no longer recognised. | Every search, copy and comparison is charged to one budget per run. A script that uses it up stops, and the message is kept in the Inbox. Expressions of users' scripts run on an engine without backtracking; a look-around, a back-reference and the other constructs that need it are refused when the script is saved. `notify` counts as an outgoing message. Automated mail gets no reply or notification. |
| [`0064`](patches/0064-listeners-prefer-post-quantum-tls.patch) | The TLS listeners preferred X25519, and offered X25519, P-256 and TLS 1.2 on every port. A listener whose TLS could not be configured came up in plain text. | `SecP384r1MLKEM1024`, then `X25519MLKEM768`, then P-384, on TLS 1.3 only. Port 25 alone also takes TLS 1.2, X25519 and P-256, last: other mail servers without anything better would otherwise deliver in plain text. ACME and self-signed certificates have P-384 keys. A listener whose TLS cannot be configured does not start. |
| [`0065`](patches/0065-parsing-a-message-has-a-memory-bound.patch) | Parsing a message, and the spam filter's reading of its text, used up to 240 times its size in memory: a list of one-letter addresses, a body of one-letter words or many empty parts of a few megabytes took a gigabyte. Messages nested in one another ended the server with 1 MB. Port 25 takes 100 MB from anyone. | The parser spends at most 16 MB on a message's parts, header fields, addresses and other list items, attached messages included, follows at most 100 levels, and takes 1 MB of header fields. Port 25 takes three quarters of that and answers `550 5.6.0` beyond it: about 20,000 recipients in `To` and `Cc`, or 3,000 attachments, still pass. Nothing is left out of a message that is taken. The spam filter reads 1 MB of text (4 MB of HTML) of the body, and as much of the attached texts; a message with more is delivered whole and tagged `TEXT_PARTLY_READ`. Large messages from outside share 512 MB while they are checked, and wait (`452`) when it is used up. |
| [`0066`](patches/0066-unfinished-input-has-a-memory-bound.patch) | What someone had sent but not finished was held without a common limit, before sign-in on every port: eleven unfinished messages of 99 MB, fourteen IMAP or ManageSieve logins with a 40 MB password, or some 700 `POST /api/…` requests ended a server with 1.25 GB. So did twenty queued messages of 40 MB that were due for a mailbox at the same moment. | Messages being received from senders that are not signed in draw on the 512 MB of `0065` as they grow, 256 MB of it at most, and delivering a large message to a mailbox waits for its part of it. The first 256 KB of each message, and the checks of small ones, have memory of their own, so ordinary mail is taken meanwhile. Beyond it the answer is `452`, what was received is freed, and once others are refused, a message older than a minute is ended with `421`. IMAP and ManageSieve take 32 KB per request before sign-in, HTTP at most 64 KB of header fields, and 32 KB in a body that needs no sign-in. At most 2048 mail server connections, and 3072 connections that are web or not signed in, are open at once, whatever the listeners' own limits say. The container needs room for them: set `ulimits: nofile: 65536`, Docker may give 1024 open files only. After a refused `BDAT` chunk the sender starts again with `MAIL`; the server used to queue the rest as the whole message. |
| [`0067`](patches/0067-system-sieve-scripts-have-no-work-budget.patch) | With `0063` the administrator's own scripts had the same budget as a user's. One that uses it up ends and the message is accepted, so a script that refuses programs inside attachments let them through once the attachment was larger than a few hundred kilobytes. | Scripts only an administrator can write have no work budget. The limits on the instructions they run and on the size of an expression stay. |

`0001` and `0002` change what is stored in the index, so a deployment has to run a store-wide
reindex once (`0003` to `0067` do not touch the index). The image says which index it writes: the label
`io.github.kempu.stalwart-server.search-index-format` (from `SEARCH_INDEX_FORMAT` in
`upstream.lock`) changes exactly when the index does, so a deployment can compare it with what
its database was last reindexed to and reindex only then. The harness's `rollout` mode rehearses
that reindex.

`0004` changes what delivery decides, not the index. Whether a message has an attachment is
decided once, when it is delivered or imported, and stored with it; Email/get returns that, and a
reindex rebuilds the index's `hasAttachment` from it rather than from the message. So mail
delivered before the patched image keeps its old answer, a reindex included (the harness's
`rollout` mode measures exactly that), and only Email/parse, which reads the message itself,
answers afresh.

`0005` and `0006` carry their own tests, run in the patched tree (`src/` after
`scripts/ci-prepare.sh`): `cargo test -p directory` builds OIDC directories against a stand-in
identity provider on 127.0.0.1 that is down, failing, misconfigured or serving a key made for the
test, checks that building one never waits for a provider that is down, and checks that a stored
secret never reaches an error; `cargo test -p common --lib
auth::oauth::token` checks the same for a token that does not decode.

Of the backported fixes, `0008`, `0011`, `0017`, `0019` and `0022` carry tests in
`cargo test -p common` (what the autoconfig endpoints write for a hostile address; which accounts
an upload may go to; the IPv6 rate key and the blocked list; when a session's token renews and
that an unchanged rebuild never ends one; who counts as a sharee), `0009` in `-p store` (the
settings file's mode), `0016` and `0023` in `-p imap_proto` (a token flood is refused; CR or LF
goes out as a literal), `0020` in `-p utils` (an endless error body is read only to the limit),
and `0021` and `0022` in `-p jmap` (which credentials each method reaches; which changes touch
`shareWith`). `0025` carries tests in `cargo test -p groupware --lib scheduling::attendee`
(who an attendee's change invites, and that their reminders are not sent), and `0026` in
`cargo test -p groupware --lib scheduling::organizer` (a notes-only edit of rich-text notes sends
the guest an update, and the invitation, update and cancellation carry the notes as plain text)
and `scheduling::attendee` (an attendee may still write rich-text notes of their own), and `0028`
in `scheduling::organizer` too (the invitation and an update carry the link in a `DESCRIPTION`,
after the notes, derived unless the organizer wrote one, never twice, and the `CONFERENCE` gets
`VALUE=URI`). `0027`'s
templates and pages are checked by `cargo test -p common --lib config::groupware` (the calendar
email templates still parse and their minified copies match) and by the `http` crate's
`gzipped_static_pages_are_in_sync` (each served page's `.min.gz` is its `.min`). Of `0040` to `0048`, `0040` carries tests in
`cargo test -p services` (a name with a private address resolves to nothing) and `-p common` (a
nested `blob:` address), `0041` and `0044` in `-p common --lib sharing` (which items a shared
calendar shares; which grants hand out more than is held), `0046` in `-p jmap --lib file::set`
(which folders may be added to and removed from) and `0047` in
`-p groupware --lib scheduling::format` (a long rule is listed once). The access harness measures
all of them but `0040`, which the push harness does, and `0047`. The others change request
handling that only a running server exercises.

`0060` to `0062` carry tests in `cargo test -p smtp --lib --features test_mode` (which `From` headers are refused; that
the report limits hold; that no address or parameter with a line break is written), `0062` and
`0063` in `cargo test -p sieve-rs --lib` (addresses and headers a script makes; that every costly
instruction ends within the budget, that ordinary scripts are not limited, and which expressions
are refused, and, for `0067`, that a script without a budget reads all of a large message), and `0064` in `cargo test -p common --lib config::server::tls` (the group and
version real handshakes agree on, per port). `0065` carries tests in
`cargo test -p mail-parser --features full_encoding` (what crafted header fields and parts make the
parser allocate, measured at the allocator; that ordinary large mail is taken whole; that a message
that was taken in still parses with the fields the server adds), in `-p smtp` as above (how much
memory the checks of a message need) and in `-p spam-filter --lib` (how much text is read), and
`0066` in `-p common --lib network::memory` (how messages share the memory, when a slow one gives it
up, and how many connections there may be). The hardening harness below checks them on a running
server, and is what checks the limits of `0066` on each port.

### The Sieve engine and the mail parser

Stalwart takes its Sieve engine, `sieve-rs`, and its mail parser, `mail-parser`, from crates.io.
`0062` and `0063` change the first and `0065` the second, so `scripts/ci-prepare.sh` also clones
those crates at the commits `upstream.lock` pins into `src/crates/`, and `0062` and `0065` point
the workspace at them. The changes are then ordinary patches here, reviewed and applied like the
others, instead of a fork published elsewhere.

## Building

`upstream.lock` pins everything: the upstream tag and commit, the build and runtime images by
digest, the features, the release name. A build is two steps, and no version is stated anywhere else:

1. `scripts/build-binary.sh`, in a container of the image `build.Dockerfile` makes: the pinned Rust
   image with a C++ compiler and libclang. It runs `scripts/ci-prepare.sh`, which runs the publish
   gate, clones that commit, refuses it if it is not the pinned one and applies `patches/` in
   order. Then it compiles the server and refuses a binary that is not x86-64. It leaves `out/`:
   the binary and the `Dockerfile`.
2. `docker build` of `out/`, for linux/amd64.

```sh
bash scripts/build-image.sh                  # both, into local docker: stalwart-server:<RELEASE>
```

The published image is built by the same two, each in a step of its own, so the compile has a whole
container's memory.

The binary is x86-64 whatever the host: an arm64 machine cross-compiles, and emulates only the
image's few `RUN` steps.

There are four differences to upstream's own Dockerfile:

- **Every image is pinned by digest**; upstream's floats on `:latest`.
- **Only `CARGO_FEATURES` is compiled** (`postgres s3`), and **not `enterprise`**: that code is
  under the Stalwart Enterprise License, not the AGPL this build is published under. Without a
  licence key the upstream image runs that code switched off, so for a deployment without one the
  behaviour is the same. The one difference visible from outside is `/api/account` reporting the
  edition as `oss` rather than `community`.
- **Thin LTO and 16 codegen units**, instead of fat LTO with one unit, which needs several times
  the memory and time.
- **OpenTelemetry comes from its own repository.** Upstream's `Cargo.lock` takes it from upstream's
  fork, `github.com/stalwartlabs/opentelemetry-rust`, which is no longer public, so a build from
  scratch could not fetch it. The commit the lock pins is still served by
  `github.com/open-telemetry/opentelemetry-rust`, the repository the fork was made from, and the
  build fetches it there (a git `insteadOf`). The lock file is unchanged and cargo checks the
  checkout is the pinned commit, so the source is the same.

**Memory.** Measured on v0.16.21-kempu.1: the build peaks at about 4.1 GB, and nearly all of it
is the last step, linking the server with thin LTO across every crate, which needs about 4 GB
whatever `BUILD_JOBS` is. Under a 3.8 GB cap that link is killed with SIGKILL at the end of the
build. The largest single crate, `registry` (about 87,000 lines of generated code), peaks at
1.45 GB. Give the compile 5 GB. A BuildKit daemon often has less than that, which is why the
compile is not a stage of the `Dockerfile`.

Give its container no secret: the compile runs the build code of several hundred crates.

The image carries `/usr/share/doc/stalwart/SOURCE`, naming this repository and the exact
revision it was built from.

## The search harness

`harness/` runs one Stalwart on one PostgreSQL 16, seeds a fixed, invented corpus (mail and
calendar events) into a throwaway account, and checks what each search finds against what it
should find:

```sh
harness/run.sh stock                       # upstream's image: records the broken answers
harness/run.sh patched IMAGE               # a patched image from an empty database
harness/run.sh rollout IMAGE               # stock indexes the data, the patched image then
                                           # answers from those rows, a reindex, then again
```

It also imports a few messages with parts (a signature logo shown by its Content-ID in the two
shapes mail programs send it, an attached document, a picture without a Content-ID, one the HTML
does not show, a shown one marked `attachment`, an attached message, a photo in a
`multipart/mixed` body) and asks each surface that answers `hasAttachment`: Email/get, the
`hasAttachment` filter of Email/query, and Email/parse.

`rollout` is the rollout itself: the patched server must answer exactly as stock did over rows
stock indexed (nothing lost before the reindex), and answer correctly after it, except that what
delivery decided (`hasAttachment`) stays as stock decided it. Run it on every
upstream update before moving `upstream.lock`; a probe whose stock answer changes is upstream
fixing (or breaking) something, and says which.

### The push harness

```sh
harness/run.sh push stock                  # upstream's image: posts to a private address too
harness/run.sh push patched IMAGE          # a patched image
```

The mail app narrows its push subscription with an `emailPush` filter so that mail a Sieve rule
or the spam filter files into Archive, Junk, Trash, Sent or Drafts never wakes a phone, and the
push relay wakes on the `EmailPush` object the server then posts. `push` measures every claim that
rests on: without the filter an Archive delivery posts a `StateChange`; the filter can be set on
a live subscription; with `inMailboxOtherThan` those five folders post nothing while the Inbox
and a user's own folder each post one `EmailPush`; and with no properties the post is exactly
`{"@type": "EmailPush", "accountId", "emails": [{}], "state"}`. It also subscribes
under a name that leads to a private address, which must get no request at all (`0040`): the
stand-in for the relay therefore has a public address, on a bridge network of this machine's that
borrows the subnet of AS112, and a private one. Mail is delivered over SMTP because only the
delivery path raises the push. The stand-in records the posts behind a certificate from a CA made for the run. Run it with the image being deployed, and on
every upstream update.

### The sharing harness

```sh
harness/run.sh sharing stock               # upstream's image: records the refusals
harness/run.sh sharing patched IMAGE       # a patched image
```

A client takes a shared collection's `isSubscribed` as the person's choice of whether it is in
their app, so Remove is an unsubscribe and Add a subscribe. `sharing` measures what that rests on,
with three people (an owner, one who may only read, one who may also write): whether a person who
may only read a shared mailbox, calendar and address book can subscribe and unsubscribe it; that a
rename, a colour, a change of who it is shared with, and a subscription sent together with any of
them are still refused to that person and allowed to the one who may write; what each person reads
before choosing, including for a calendar the owner adds later; and that one person's choice
changes neither the owner's nor another person's, and survives the owner sharing the calendar with
someone else. Run it with the image being deployed, and on every upstream update.

### The scheduling harness

```sh
harness/run.sh scheduling stock            # upstream's image: no Sent copy, nothing to a guest,
                                           # no plain notes, no update for a notes-only edit,
                                           # the vendor's logo and PRODID, no link in DESCRIPTION
harness/run.sh scheduling patched IMAGE    # a patched image
```

`scheduling` measures `0024` to `0028` on a running server, with an organizer and an attendee
on one domain: that the organizer's invitation reaches the attendee, and that one copy of it is
filed, read, in the organizer's Sent, addressed to the attendee, carrying the calendar object and
no RSVP link; then that when the attendee accepts and adds a guest on another domain, the
attendee's Sent holds the reply to the organizer and the invitation to the guest, sent from the
attendee and without RSVP links. A copy is filed only for a message the queue accepted, so the
guest's copy is the proof it was sent. Then the organizer invites the attendee to a meeting whose
notes are HTML and edits only the notes: the invitation's calendar object carries the notes as a
plain `DESCRIPTION`, the edit sends the attendee an update that carries the new notes the same
way and keeps the sequence, its email shows them, and the attendee's event holds the new notes.
The invitation's one inline image is, byte for byte, the logo `0027` adds, and its calendar
object's `PRODID` names Work Suite. Last, the organizer invites the attendee to a meeting with a
video link and HTML notes: the invitation's `DESCRIPTION` carries the notes and then the link,
marked `DERIVED`, its `CONFERENCE` has `VALUE=URI`, and the attendee's event holds the link as
its video link and not again in its notes or locations. Run it with the image being deployed,
and on every upstream update.

### The directory harness

```sh
harness/run.sh directory stock             # upstream's image: records the one directory
harness/run.sh directory patched IMAGE     # a patched image
```

`directory` measures `0029` with two organisations on one server, one of them on two domains, and
one person of the other who shares a calendar and an address book with someone of the first. Down
each path that names an account (Principal/get, Principal/query and its filters,
Principal/getAvailability, the `shareWith` of each kind of collection, DAV principals, homes,
listings, search, ACL, multiget, copy and free-busy, IMAP SETACL) it asks about a stranger and about
an account that does not exist, and compares the two answers; and it asks the same about a
colleague, a colleague and a shared mailbox on the organisation's other domain, and the person who
shares, all of whom must be found. It also checks that a share shows neither side the rest of the
other's organisation, and that an administrator still sees everyone. Run it with the image being
deployed, and on every upstream update.

### The replies harness

```sh
harness/run.sh replies stock               # upstream's image: trusts every reply
harness/run.sh replies patched IMAGE       # a patched image
```

`replies` measures `0030` with a spam threshold so low that the filter calls every message spam, so
that only trust keeps one in the Inbox. The recipient has written to a partner; over SMTP come a
reply in the partner's name that fails DMARC, a reply from a domain without DMARC, a message from the
partner that answers nothing, and the partner's own reply, which passes DMARC. Only the last may stay
in the Inbox and be learned from. The harness brings its own DNS, so nothing is looked up outside.
Run it with the image being deployed, and on every upstream update.

### The access harness

```sh
harness/run.sh access stock                # upstream's image: records what is open
harness/run.sh access patched IMAGE        # a patched image
```

`access` measures `0041` to `0046` and `0048` on a running server: each case is something one
account could do to another's data, and each refusal is paired with the same request succeeding
for someone who may make it. An event numbered like a shared calendar, and a contact like a
shared address book; a refused `PUT` that shows
the item, and reports without the permission to list; an address repeated in a multiget; a person
who may share on granting more than they hold, for all four kinds over JMAP, over WebDAV and over
IMAP; a cancellation another account sends in the organizer's name; creating in, moving into and
copying into a folder; and a device sign-in for a client that registered itself, one nobody
registered and one an administrator did. Run it with the image being deployed, and on every
upstream update.

### The hardening harness

```sh
harness/run.sh hardening stock             # upstream's image: records the holes
harness/run.sh hardening patched IMAGE     # a patched image
```

`hardening` measures `0060` and `0062` to `0067` on a running server: which TLS groups and
versions port 465 and port 25 agree on, and which they prefer; that a malformed `From` is refused
and an ordinary one is not; that a line break in `ENVID` or `ORCPT` is refused; that a script with a
backtracking expression cannot be saved; that a message whose script would run for minutes
arrives within one; how much memory the server, in a container of 1280 MB, uses for one crafted
message near the size limit, and for many connections on ports 25, 993, 4190 and 8080 that never
finish what they send, and for large deliveries at the same moment; and that ordinary mail is taken
meanwhile. It needs an OpenSSL of 3.5 or later on the host, for the post-quantum groups.
Run it with the image being deployed, and on every upstream update.

## Hygiene

Everything here is public, including every commit's author line. `scripts/check-hygiene.sh`
runs before every build and refuses one when a commit is not authored under a GitHub no-reply
address, when anything carries a session link, or when a patch or the harness adds an e-mail
address outside the reserved example domains. The build pipeline adds a private list of names
that must never appear here.

## License

AGPL-3.0-only, as upstream ([`LICENSE`](LICENSE)). Stalwart is © Stalwart Labs LLC.
