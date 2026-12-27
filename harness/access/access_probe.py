#!/usr/bin/env python3
"""The access probe: what a person can reach, change or pass on beyond what they were given.

Each case is something one account could do to another's data. The stock run expects the hole,
the patched run expects it closed, and each refusal is paired with the same request succeeding
for someone who may make it, so a refusal measures the rule and not a broken request:

  1. A calendar is shared, and an event in ANOTHER calendar of the owner's happens to have that
     calendar's number: the event stays private. The same for address books (patch 0041).
  2. A 412 answer to a conditional PUT carries the item only for someone who may read it, and
     the ACL and sync reports need the permission a PROPFIND needs (patch 0042).
  3. A multiget answers an item once, however often its address is repeated (patch 0043).
  4. A person something is shared with, who may share it on, grants no right they do not hold:
     over JMAP for all four kinds, over WebDAV and over IMAP (patch 0044).
  5. A cancellation sent by another local account under the organizer's From address does not
     touch the attendee's event; the organizer's own does (patch 0045).
  6. A person who may only read a shared folder creates nothing in it and moves nothing into
     it, and a WebDAV copy needs the right to add (patch 0046).
  7. The device sign-in is refused to a client that registered itself, or did not register, and
     open to one an administrator registered (patch 0048).

Run through `run.sh access EXPECT [IMAGE]`, EXPECT being `stock` or `patched`.

Standard library only, and every name and address in it is invented.
"""

import imaplib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing)

MAIL = p.MAIL
CAL = p.CAL
BOOK = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:contacts"]
FILE = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode"]
SUBMIT = MAIL + ["urn:ietf:params:jmap:submission"]
USING = {"Calendar": CAL, "AddressBook": BOOK, "Mailbox": MAIL, "FileNode": FILE}
IMAPS_PORT = int(os.environ.get("HARNESS_IMAPS_PORT", "10993"))

# owner shares; reader may read; writer may write; blind may add but not read; sharer may read
# and share on; other is who the sharer shares with; limited may not list its own calendars.
PEOPLE = ["owner", "reader", "writer", "blind", "sharer", "other", "limited"]
READ = {"Calendar": {"mayReadFreeBusy": True, "mayReadItems": True},
        "AddressBook": {"mayRead": True},
        "Mailbox": {"mayReadItems": True},
        "FileNode": {"mayRead": True}}
WRITE = {"Calendar": {"mayWriteAll": True},
         "AddressBook": {"mayWrite": True},
         "Mailbox": {"mayAddItems": True, "mayRemoveItems": True},
         "FileNode": {"mayAddChildren": True, "mayRename": True, "mayModifyContent": True}}
DELETE = {"mayDelete": True}
SECRET = "Confidential accessmarker"

FAILURES = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


def addr(who):
    return f"{who}@{p.DOMAIN}"


def auth(who):
    return p.basic(addr(who), os.environ["HARNESS_USER_PASSWORD"])


def create_people():
    domain = p.call(p.ADMIN, ["x:Domain/set", {"create": {"d": {"name": p.DOMAIN}}}, "d"],
                    auth=p.ADMIN_AUTH)["d"]["created"]["d"]["id"]
    for who in PEOPLE:
        account = {
            "@type": "User", "name": who, "domainId": domain,
            "credentials": {"0": {"@type": "Password", "secret": os.environ["HARNESS_USER_PASSWORD"]}},
        }
        if who == "limited":
            account["permissions"] = {"@type": "Merge", "enabledPermissions": {},
                                      "disabledPermissions": {"davCalPropFind": True}}
        p.call(p.ADMIN, ["x:Account/set", {"create": {"a": account}}, "a"], auth=p.ADMIN_AUTH)


def own_account(who):
    return p.http("GET", f"{p.BASE}/jmap/session", auth=auth(who))["primaryAccounts"]["urn:ietf:params:jmap:mail"]


def raw(who, using, method, args):
    """One call, returned whole: a refusal is an answer here, not an error."""
    out = p.http("POST", f"{p.BASE}/jmap", json.dumps(
        {"using": using, "methodCalls": [[method, args, "c"]]}).encode(), auth=auth(who))
    name, body, _ = out["methodResponses"][0]
    if name == "error":
        raise SystemExit(f"{who} {method}: JMAP error {json.dumps(body)}")
    return body


def update(who, kind, acc, cid, patch):
    """True when the server took the update, else the SetError type."""
    got = raw(who, USING[kind], f"{kind}/set", {"accountId": acc, "update": {cid: patch}})
    if cid in (got.get("updated") or {}):
        return True
    return (got.get("notUpdated") or {}).get(cid, {}).get("type", json.dumps(got))


def create(who, kind, acc, value, using=None):
    """The new id, or the SetError type after a `!`."""
    got = raw(who, using or USING[kind], f"{kind}/set", {"accountId": acc, "create": {"n": value}})
    if "n" in (got.get("created") or {}):
        return got["created"]["n"]["id"]
    return "!" + (got.get("notCreated") or {}).get("n", {}).get("type", json.dumps(got))


def share(kind, acc, cid, grants):
    took = update("owner", kind, acc, cid, {f"shareWith/{pid}": rights for pid, rights in grants.items()})
    if took is not True:
        raise SystemExit(f"the owner could not share {kind} {cid}: {took}")


def request(who, method, path, body=None, headers=None, form=False):
    """One HTTP request, returned as (status, body) whatever the status."""
    head = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/xml"}
    if who:
        head["Authorization"] = auth(who)
    head.update(headers or {})
    req = urllib.request.Request(p.BASE + path, data=body.encode() if body is not None else None,
                                 method=method, headers=head)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def must(status, wanted, what):
    if status[0] not in wanted:
        raise SystemExit(f"{what} -> HTTP {status[0]}: {status[1][:500]}")


def dav(kind, who, *rest):
    return f"/dav/{kind}/{urllib.parse.quote(addr(who), safe='')}/" + "/".join(rest)


def event(uid, title):
    return ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Harness//EN\r\nBEGIN:VEVENT\r\n"
            f"UID:{uid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\n"
            f"SUMMARY:{title}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")


def card(uid, name):
    return f"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{uid}\r\nFN:{name}\r\nEND:VCARD\r\n"


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

def same_number(patched, ids, shared):
    """1. An item whose id equals the shared collection's id, for calendars and address books."""
    owner = ids["owner"]

    def add(kind, collection, title):
        value = {"@type": "Event", "calendarIds": {collection: True}, "title": title,
                 "start": "2027-03-01T10:00:00", "duration": "PT1H", "timeZone": "Etc/UTC"}
        if kind == "ContactCard":
            value = {"@type": "Card", "version": "1.0", "addressBookIds": {collection: True},
                     "name": {"full": title}}
        got = create("owner", kind, owner, value, CAL if kind == "CalendarEvent" else BOOK)
        if got.startswith("!"):
            raise SystemExit(f"the owner could not create a {kind}: {got}")
        return got

    for kind, item, using, prop in (("Calendar", "CalendarEvent", CAL, "title"),
                                    ("AddressBook", "ContactCard", BOOK, "name")):
        private = create("owner", kind, owner, {"name": "Private"})
        for _ in range(40):
            twin = add(item, private, SECRET)
            if twin == shared[kind]:
                break
        else:
            raise SystemExit(f"no {item} got the shared {kind}'s id {shared[kind]}")
        open_one = add(item, shared[kind], "Shared item")
        got = raw("reader", using, f"{item}/get", {"accountId": owner, "ids": None, "properties": [prop]})
        seen = sorted(e["id"] for e in got["list"])
        expect(seen == sorted([open_one] if patched else [open_one, twin]),
               f"{item}/get gives the reader of one {kind} the ids {seen}: {open_one} is in it, "
               f"{twin} is private and numbered like it")
        got = raw("reader", using, f"{item}/get", {"accountId": owner, "ids": [twin], "properties": [prop]})
        expect((SECRET in json.dumps(got["list"])) == (not patched),
               f"the private {item} asked for by its id: {json.dumps(got['list'])}")


def dav_reads(patched, ids, cal, book):
    """2. A 412 with a body, and reports without the permission to list."""
    owner = ids["owner"]
    folder = create("owner", "FileNode", owner, {"name": "Inbound"})
    share("FileNode", owner, folder, {ids["blind"]: WRITE["FileNode"],
                                      ids["reader"]: {**READ["FileNode"], **WRITE["FileNode"]}})
    items = {
        "cal": (dav("cal", "owner", "default", "secret.ics"), event("secret-1", SECRET), "text/calendar"),
        "card": (dav("card", "owner", "default", "secret.vcf"), card("secret-2", SECRET), "text/vcard"),
        "file": (dav("file", "owner", "Inbound", "secret.txt"), SECRET, "text/plain"),
    }
    # `blind` may write these and not read them. Reading something else of the owner's is what
    # lets them reach the account at all.
    elsewhere = {"Calendar": {"name": "Open"}, "AddressBook": {"name": "Open"}, "FileNode": {"name": "Open"}}
    for kind, value in elsewhere.items():
        share(kind, owner, create("owner", kind, owner, value), {ids["blind"]: READ[kind]})
    share("Calendar", owner, cal, {ids["blind"]: WRITE["Calendar"],
                                   ids["writer"]: {**READ["Calendar"], **WRITE["Calendar"]}})
    share("AddressBook", owner, book, {ids["blind"]: WRITE["AddressBook"],
                                       ids["writer"]: {**READ["AddressBook"], **WRITE["AddressBook"]}})
    share("FileNode", owner, folder, {ids["writer"]: {**READ["FileNode"], **WRITE["FileNode"]}})
    for kind, (path, body, ctype) in items.items():
        must(request("owner", "PUT", path, body, {"Content-Type": ctype}), (201, 204), f"PUT {path}")
        if kind == "file":
            node = next(n["id"] for n in raw("owner", FILE, "FileNode/get", {
                "accountId": owner, "ids": None, "properties": ["name"]})["list"] if n["name"] == "secret.txt")
            share("FileNode", owner, node, {ids["blind"]: WRITE["FileNode"],
                                            ids["writer"]: {**READ["FileNode"], **WRITE["FileNode"]}})
        for who, reads in (("writer", True), ("blind", not patched)):
            status, answer = request(who, "PUT", path, body.replace(SECRET, "Other"), {
                "Content-Type": ctype, "If-None-Match": "*", "Prefer": "return=representation"})
            shown = SECRET in answer
            expect(status == 412 and shown is reads,
                   f"a refused PUT by someone who {'may' if who == 'writer' else 'may not'} read the {kind} item "
                   f"answers {status} {'with' if shown else 'without'} it")

    home = dav("cal", "limited", "default") + "/"
    acl = ('<?xml version="1.0"?><D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname/></D:prop>'
           '</D:acl-principal-prop-set>')
    sync = ('<?xml version="1.0"?><D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level>'
            '<D:prop><D:getetag/></D:prop></D:sync-collection>')
    status, _ = request("limited", "PROPFIND", home, None, {"Depth": "1"})
    expect(status == 403, f"an account without the permission to list calendars is refused a PROPFIND ({status})")
    for name, report in (("acl-principal-prop-set", acl), ("sync-collection", sync)):
        status, _ = request("limited", "REPORT", home, report, {"Depth": "0"})
        expect(status == (403 if patched else 207), f"  and a {name} report answers {status}")
        status, _ = request("owner", "REPORT", dav("cal", "owner", "default") + "/", report, {"Depth": "0"})
        expect(status == 207, f"  while the owner's {name} report answers {status}")


def multiget(patched):
    """3. One address, asked for three times."""
    path = dav("cal", "owner", "default", "secret.ics")
    second = dav("cal", "owner", "default", "second.ics")
    must(request("owner", "PUT", second, event("secret-3", "Second"), {"Content-Type": "text/calendar"}),
         (201, 204), "PUT the second event")
    hrefs = "".join(f"<D:href>{h}</D:href>" for h in (path, path, second, path))
    status, answer = request("owner", "REPORT", dav("cal", "owner", "default") + "/",
                             '<?xml version="1.0"?><C:calendar-multiget xmlns:D="DAV:" '
                             'xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>'
                             f'{hrefs}</C:calendar-multiget>', {"Depth": "1"})
    count = answer.count(f"SUMMARY:{SECRET}")
    expect(status == 207 and count == (1 if patched else 3), f"an event asked for three times is answered {count} time(s)")
    expect(answer.count("SUMMARY:Second") == 1, "  and the one asked for once, once")


def grants(patched, ids, collections):
    """4. What someone who may share on can hand out."""
    owner, sharer, other = ids["owner"], ids["sharer"], ids["other"]
    beyond = "forbidden" if patched else True
    for kind, cid in collections.items():
        if kind == "Mailbox":
            may_share = {"mayReadItems": True, "mayRename": True, "mayShare": True}
        elif kind == "FileNode":
            may_share = {"mayRead": True, "mayRename": True, "mayShare": True}
        else:
            # Modifying the collection is part of writing here, so the right not held is to delete.
            may_share = {**READ[kind], **WRITE[kind], "mayShare": True}
        share(kind, owner, cid, {sharer: may_share})
        took = update("sharer", kind, owner, cid, {f"shareWith/{other}": READ[kind]})
        expect(took is True, f"a sharer passes on reading a {kind}: got {took}")
        took = update("sharer", kind, owner, cid, {f"shareWith/{other}": {**READ[kind], **DELETE}})
        expect(took == beyond, f"  and deleting it, which they may not: want {beyond}, got {took}")
        took = update("sharer", kind, owner, cid, {f"shareWith/{sharer}": {**may_share, **DELETE}})
        expect(took == beyond, f"  and gives themselves the right to delete it: want {beyond}, got {took}")
        share(kind, owner, cid, {sharer: may_share, other: {**READ[kind], **DELETE}})
        took = update("sharer", kind, owner, cid, {f"shareWith/{ids['reader']}": READ[kind]})
        expect(took is True, f"  and still shares it on when someone else holds more: got {took}")

    # A new item in a shared folder, shared by whoever creates it
    folder = collections["FileNode"]
    share("FileNode", owner, folder, {sharer: {"mayRead": True, "mayAddChildren": True, "mayShare": True}})
    for name, rights, want in (("Passed on", READ["FileNode"], True),
                               ("Too much", {**READ["FileNode"], **DELETE}, not patched)):
        got = create("sharer", "FileNode", owner, {"name": name, "parentId": folder, "shareWith": {ids["limited"]: rights}})
        expect((not got.startswith("!")) is want, f"a sharer creates a shared folder '{name}': got {got}")

    # The same over WebDAV
    def acl(privileges):
        principal = f"/dav/pal/{urllib.parse.quote(addr('other'), safe='')}/"
        return request("sharer", "ACL", dav("cal", "owner", "default") + "/",
                       '<?xml version="1.0"?><D:acl xmlns:D="DAV:">'
                       + "".join(f"<D:ace><D:principal><D:href>{who}</D:href></D:principal><D:grant>"
                                 + "".join(f"<D:privilege><D:{x}/></D:privilege>" for x in what)
                                 + "</D:grant></D:ace>" for who, what in
                                 ((principal, privileges),
                                  (f"/dav/pal/{urllib.parse.quote(addr('sharer'), safe='')}/",
                                   ["read", "write-content", "write-acl"])))
                       + "</D:acl>")
    cal = collections["Calendar"]
    share("Calendar", owner, cal, {sharer: {**READ["Calendar"], **WRITE["Calendar"], "mayShare": True}, other: None})
    status, _ = acl(["read"])
    expect(status == 200, f"a sharer passes on reading a calendar over WebDAV ({status})")
    status, answer = acl(["read", "write"])
    expect(status == (403 if patched else 200), f"  and writing with deleting, which they may not ({status} {answer[-120:]!r})")

    # And over IMAP
    box = collections["Mailbox"]
    share("Mailbox", owner, box, {sharer: {"mayReadItems": True, "mayRename": True, "mayShare": True}, other: None})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the server under test, on this machine, with its own certificate
    with imaplib.IMAP4_SSL("127.0.0.1", IMAPS_PORT, ssl_context=ctx, timeout=60) as imap:
        imap.login(addr("sharer"), os.environ["HARNESS_USER_PASSWORD"])
        listed = [line.decode() for line in imap.list()[1] if line]
        name = next(m.group(1) for line in listed if (m := re.search(r'"([^"]*Projects)"$', line)))
        took = imap.setacl(f'"{name}"', addr("other"), "lr")[0]
        expect(took == "OK", f"a sharer passes on reading a mailbox over IMAP: {took}")
        took = imap.setacl(f'"{name}"', addr("other"), "lrx")[0]
        expect(took == ("NO" if patched else "OK"), f"  and deleting it, which they may not: {took}")


def forged_cancel(patched, ids):
    """5. A CANCEL under someone else's From."""
    owner, reader = ids["owner"], ids["reader"]
    cal = raw("owner", CAL, "Calendar/get", {"accountId": owner, "properties": ["id"]})["list"][0]["id"]

    def person(who, roles, status):
        return {"@type": "Participant", "email": addr(who), "calendarAddress": f"mailto:{addr(who)}",
                "roles": roles, "participationStatus": status}
    made = p.call(CAL, ["CalendarEvent/set", {"accountId": owner, "sendSchedulingMessages": True, "create": {"e": {
        "@type": "Event", "calendarIds": {cal: True}, "title": "Board meeting", "uid": "board-1@harness.example.org",
        "start": "2027-04-01T10:00:00", "duration": "PT1H", "timeZone": "Etc/UTC",
        "organizerCalendarAddress": f"mailto:{addr('owner')}",
        "participants": {"o": person("owner", {"owner": True, "attendee": True}, "accepted"),
                         "a": person("reader", {"attendee": True}, "needs-action")},
    }}}, "s"], auth=auth("owner"))["s"]["created"]["e"]["id"]

    def status():
        """The attendee's own copy: its status, or `gone`."""
        found = raw("reader", CAL, "CalendarEvent/query", {"accountId": reader})["ids"]
        got = raw("reader", CAL, "CalendarEvent/get", {"accountId": reader, "ids": found,
                                                       "properties": ["title", "status"]})["list"]
        return next((e.get("status") or "confirmed" for e in got if e.get("title") == "Board meeting"), "gone")
    p.wait_for("the invitation in the attendee's calendar", lambda: status() == "confirmed", 90)

    # `other` submits it from their own address, as the server demands, with the organizer in From.
    acc = ids["other"]
    ics = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Harness//EN\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\n"
           "UID:board-1@harness.example.org\r\nDTSTAMP:20270102T000000Z\r\nDTSTART:20270401T100000Z\r\n"
           f"SEQUENCE:9\r\nSTATUS:CANCELLED\r\nORGANIZER:mailto:{addr('owner')}\r\n"
           f"ATTENDEE:mailto:{addr('reader')}\r\nSUMMARY:Board meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    message = (f"From: {addr('owner')}\r\nTo: {addr('reader')}\r\nSubject: Cancelled: Board meeting\r\n"
               "Message-ID: <forged-1@harness.example.org>\r\nDate: Fri, 01 Jan 2027 10:00:00 +0000\r\n"
               "MIME-Version: 1.0\r\nContent-Type: text/calendar; method=CANCEL; charset=utf-8\r\n\r\n" + ics)
    blob = p.http("POST", f"{p.BASE}/jmap/upload/{acc}/", message.encode(), "message/rfc822", auth("other"))["blobId"]
    boxes = raw("other", MAIL, "Mailbox/get", {"accountId": acc, "properties": ["role"]})["list"]
    drafts = next(b["id"] for b in boxes if b.get("role") == "drafts")
    email = raw("other", MAIL, "Email/import", {"accountId": acc, "emails": {
        "m": {"blobId": blob, "mailboxIds": {drafts: True}}}})["created"]["m"]["id"]
    who = raw("other", SUBMIT, "Identity/get", {"accountId": acc})["list"][0]["id"]
    sent = raw("other", SUBMIT, "EmailSubmission/set", {"accountId": acc, "create": {"s": {
        "identityId": who, "emailId": email,
        "envelope": {"mailFrom": {"email": addr("other")}, "rcptTo": [{"email": addr("reader")}]}}}})
    if "s" not in (sent.get("created") or {}):
        raise SystemExit(f"the forged message was not accepted for delivery: {json.dumps(sent)}")

    inbox = next(b["id"] for b in raw("reader", MAIL, "Mailbox/get", {"accountId": reader, "properties": ["role"]})["list"]
                 if b.get("role") == "inbox")

    def arrived():
        found = raw("reader", MAIL, "Email/query", {"accountId": reader, "filter": {"inMailbox": inbox}})["ids"]
        got = raw("reader", MAIL, "Email/get", {"accountId": reader, "ids": found, "properties": ["messageId"]})["list"]
        return any("forged-1@harness.example.org" in (m.get("messageId") or []) for m in got)
    p.wait_for("the forged cancellation in the attendee's Inbox", arrived, 90)
    time.sleep(3)
    now = status()
    expect((now == "confirmed") is patched, f"after a cancellation another account sent as the organizer, the event is {now}")

    if patched:
        p.call(CAL, ["CalendarEvent/set", {"accountId": owner, "sendSchedulingMessages": True, "destroy": [made]}, "d"],
               auth=auth("owner"))
        p.wait_for("the organizer's own cancellation", lambda: status() != "confirmed", 90)
        expect(True, f"  and after the organizer's own it is {status()}")


def folders(patched, ids):
    """6. Creating in and moving into a shared folder."""
    owner = ids["owner"]
    refused = "!forbidden"
    top = create("owner", "FileNode", owner, {"name": "Team"})
    inner = create("owner", "FileNode", owner, {"name": "Inner", "parentId": top})
    writer = {**READ["FileNode"], **WRITE["FileNode"], **DELETE}
    share("FileNode", owner, top, {ids["reader"]: READ["FileNode"], ids["writer"]: writer})
    share("FileNode", owner, inner, {ids["reader"]: READ["FileNode"], ids["writer"]: writer})
    got = create("reader", "FileNode", owner, {"name": "By a reader", "parentId": top})
    expect((got == refused) if patched else not got.startswith("!"), f"a reader creates a folder in a shared folder: got {got}")
    got = create("writer", "FileNode", owner, {"name": "By a writer", "parentId": top})
    expect(not got.startswith("!"), f"  and a writer does: got {got}")

    # A folder the reader may rename, and nothing else of the tree
    movable = create("owner", "FileNode", owner, {"name": "Movable", "parentId": inner})
    share("FileNode", owner, movable, {ids["reader"]: writer, ids["writer"]: writer})
    took = update("reader", "FileNode", owner, movable, {"parentId": top})
    expect(took == ("forbidden" if patched else True), f"a reader moves their folder into a shared one: got {took}")
    took = update("writer", "FileNode", owner, movable, {"parentId": top if patched else inner})
    expect(took is True, f"  and a writer does: got {took}")

    # WebDAV: renaming a folder is not adding to it
    renamer = {"mayRead": True, "mayRename": True}
    adder = {"mayRead": True, "mayAddChildren": True}
    source = create("owner", "FileNode", owner, {"name": "Source", "parentId": top})
    for node in (top, source):
        share("FileNode", owner, node, {ids["blind"]: renamer, ids["other"]: adder})
    for who, want in (("blind", 403 if patched else 201), ("other", 201 if patched else 403)):
        status, _ = request(who, "COPY", dav("file", "owner", "Team", "Source"), None, {
            "Destination": p.BASE + dav("file", "owner", "Team", f"Copy by {who}").replace(" ", "%20")})
        expect(status == want, f"a WebDAV copy by someone who may {'only rename' if who == 'blind' else 'add'}: "
                               f"want {want}, got {status}")


def device_grant(patched):
    """7. Who may start a device sign-in."""
    status, answer = request(None, "POST", "/auth/register", json.dumps({
        "client_name": "Example", "redirect_uris": ["https://client.example.com/callback"],
        "token_endpoint_auth_method": "none"}), {"Content-Type": "application/json"})
    must((status, answer), (200, 201), "registering a client")
    p.call(p.ADMIN, ["x:OAuthClient/set", {"create": {"c": {
        "clientId": "known-client", "description": "Example", "redirectUris": {"https://client.example.com/callback": True}}}},
        "c"], auth=p.ADMIN_AUTH)
    for name, client, may in (("one that registered itself", json.loads(answer)["client_id"], not patched),
                              ("one nobody registered", "unknown-client", not patched),
                              ("one an administrator registered", "known-client", True)):
        status, got = request(None, "POST", "/auth/device", urllib.parse.urlencode({"client_id": client}), form=True)
        got = json.loads(got)
        expect((status == 200 and "device_code" in got) if may else (status == 400 and got.get("error") == "unauthorized_client"),
               f"a device sign-in for {name}: {status} {sorted(got)}")


def main(mode):
    patched = mode == "patched"
    create_people()
    ids = {who: own_account(who) for who in PEOPLE}
    owner = ids["owner"]
    cal = raw("owner", CAL, "Calendar/get", {"accountId": owner, "properties": ["id"]})["list"][0]["id"]
    book = raw("owner", BOOK, "AddressBook/get", {"accountId": owner, "properties": ["id"]})["list"][0]["id"]
    # Numbered past the owner's first events, so that one of them can take the same number
    shared = {kind: create("owner", kind, owner, {"name": "Shared"}) for kind in ("Calendar", "AddressBook")}
    box = create("owner", "Mailbox", owner, {"name": "Projects"})
    folder = create("owner", "FileNode", owner, {"name": "Plans"})
    for kind, collection in shared.items():
        share(kind, owner, collection, {ids["reader"]: READ[kind]})

    same_number(patched, ids, shared)
    dav_reads(patched, ids, cal, book)
    multiget(patched)
    grants(patched, ids, {"Calendar": cal, "AddressBook": book, "Mailbox": box, "FileNode": folder})
    forged_cancel(patched, ids)
    folders(patched, ids)
    device_grant(patched)

    print(f"\naccess ({mode}): {'all as expected' if not FAILURES else f'{len(FAILURES)} differ'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("stock", "patched"):
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1]))
