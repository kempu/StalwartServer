#!/usr/bin/env python3
"""The directory probe: whose accounts a signed-in person can find, by any path that names one.

One server hosts organisations that have nothing to do with each other. A person should find
the people of their own organisation, on every domain it has, and whoever something is shared
with in either direction; any other account should answer exactly as one that does not exist.

Two organisations are seeded. Alpha has two domains: alex and blair are on the first, casey on
the second, and all three are members of one group. A shared mailbox (desk) is on the second
domain too, and nobody is a member of it. Beta has one domain: devon, emery and finley. Then:

  - devon shares a calendar with alex, so alex and devon see each other and nobody else of the
    other organisation;
  - devon shares an address book with alex, who may share it further, and with emery, whom alex
    therefore reads in its shareWith.

Each claim is measured on a running server, never read from source:

  1. HIDDEN. For every path, alex asks about emery (or finley), whom alex has nothing to do
     with, and about an account that does not exist. The answers must be the same but for the
     name asked about. Paths: Principal/get, Principal/query (each filter, and none),
     Principal/getAvailability, shareWith of each collection, any method with a foreign
     accountId; DAV principals, homes, search, listing, ACL, multiget, a copy's destination and
     the scheduling outbox; IMAP SETACL.
  2. FOUND. The same path answers for blair (own domain), casey and desk (own organisation,
     other domain) and devon (shared), so a refusal measures the rule, not a broken request.
  3. A share is not an introduction: devon's organisation stays hidden from alex, and alex's
     from devon.
  4. An administrator still sees every account, and may share across organisations; the owner
     may change such a share, and end it.

Run through `run.sh directory EXPECT [IMAGE]`, EXPECT being `stock` or `patched`. Stock records
which paths tell the two apart upstream.

Standard library only, and every name and address in it is invented.
"""

import imaplib
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing)

ALPHA, ALPHA2, BETA = "alpha.example.org", "alpha.example.net", "beta.example.com"
ALEX, BLAIR, CASEY, DESK = f"alex@{ALPHA}", f"blair@{ALPHA}", f"casey@{ALPHA2}", f"desk@{ALPHA2}"
DEVON, EMERY, FINLEY = f"devon@{BETA}", f"emery@{BETA}", f"finley@{BETA}"
NOBODY = f"nobody@{BETA}"
NAMES = {ALEX: "Alex Chen", BLAIR: "Blair Novak", CASEY: "Casey Morgan", DESK: "Desk Alpha",
         DEVON: "Devon Reyes", EMERY: "Emery Quill", FINLEY: "Finley Stone"}

CORE = "urn:ietf:params:jmap:core"
CAL = [CORE, "urn:ietf:params:jmap:calendars"]
BOOK = [CORE, "urn:ietf:params:jmap:contacts"]
FILES = [CORE, "urn:ietf:params:jmap:filenode"]
PRINCIPALS = [CORE, "urn:ietf:params:jmap:principals", "urn:ietf:params:jmap:principals:availability"]
USING = {"Calendar": CAL, "AddressBook": BOOK, "Mailbox": p.MAIL, "FileNode": FILES}
READ = {"Calendar": {"mayReadFreeBusy": True, "mayReadItems": True}, "AddressBook": {"mayRead": True},
        "Mailbox": {"mayReadItems": True}, "FileNode": {"mayRead": True}}
IMAPS_PORT = int(os.environ.get("HARNESS_IMAPS_PORT", "18993"))
ALPHABET = "abcdefghijklmnopqrstuvwxyz792013"

STOCK = False
FAILURES = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


def number(jmap_id):
    """The account number behind a JMAP id, which is what /dav/pal/_N/ takes."""
    n = 0
    for ch in jmap_id:
        n = n * 32 + ALPHABET.index(ch)
    return n


def auth(who):
    return p.basic(who, os.environ["HARNESS_USER_PASSWORD"])


def ask(who, using, method, args):
    """One JMAP call: (method name or "error", arguments), or ("http", status)."""
    req = urllib.request.Request(f"{p.BASE}/jmap", method="POST",
                                 data=json.dumps({"using": using, "methodCalls": [[method, args, "c"]]}).encode(),
                                 headers={"Authorization": p.ADMIN_AUTH if who is None else auth(who),
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            name, body, _ = json.loads(r.read())["methodResponses"][0]
            return name, body
    except urllib.error.HTTPError as e:
        e.read()
        return "http", e.code


def good(who, using, method, args):
    name, body = ask(who, using, method, args)
    if name != method or any(body.get(k) for k in ("notCreated", "notUpdated") if isinstance(body, dict)):
        raise SystemExit(f"{who} {method}: {name} {json.dumps(body)}")
    return body


def dav(who, method, path, body=None, **headers):
    req = urllib.request.Request(p.BASE + path, method=method, data=body.encode() if body else None,
                                 headers={"Authorization": auth(who), "Content-Type": "application/xml",
                                          **{k.replace("_", "-"): v for k, v in headers.items()}})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def seed():
    domains, ids = {}, {}
    for name in (ALPHA, ALPHA2, BETA):
        domains[name] = p.call(p.ADMIN, ["x:Domain/set", {"create": {"d": {"name": name}}}, "d"],
                               auth=p.ADMIN_AUTH)["d"]["created"]["d"]["id"]

    def create(address, **fields):
        local, domain = address.split("@")
        return p.call(p.ADMIN, ["x:Account/set", {"create": {"a": {
            "name": local, "domainId": domains[domain], **fields}}}, "a"],
            auth=p.ADMIN_AUTH)["a"]["created"]["a"]["id"]

    alpha_all = create(f"everyone@{ALPHA}", **{"@type": "Group"})
    beta_all = create(f"everyone@{BETA}", **{"@type": "Group"})
    ids[DESK] = create(DESK, **{"@type": "Group", "description": NAMES[DESK]})
    for who in (ALEX, BLAIR, CASEY, DEVON, EMERY, FINLEY):
        ids[who] = create(who, **{
            "@type": "User", "description": NAMES[who],
            "memberGroupIds": {alpha_all if who in (ALEX, BLAIR, CASEY) else beta_all: True},
            "credentials": {"0": {"@type": "Password", "secret": os.environ["HARNESS_USER_PASSWORD"]}}})
    return ids


def main():
    ids = seed()
    # An id no account has, close enough to the real ones to be a plausible guess.
    ids[NOBODY] = "f" + ids[EMERY][-1]
    alex, devon = ids[ALEX], ids[DEVON]

    def share(owner, kind, cid, grantee, rights, actor=None):
        return good(actor, USING[kind], f"{kind}/set",
                    {"accountId": ids[owner], "update": {cid: {f"shareWith/{ids[grantee]}": rights}}})

    # Alex's own collections, and what devon shares. The administrator shares across the two
    # organisations: that is how such a share is made (claim 4).
    own = {
        "Calendar": good(ALEX, CAL, "Calendar/get", {"accountId": alex})["list"][0]["id"],
        "AddressBook": good(ALEX, BOOK, "AddressBook/get", {"accountId": alex})["list"][0]["id"],
        "Mailbox": good(ALEX, p.MAIL, "Mailbox/set", {"accountId": alex, "create": {
            "b": {"name": "Projects"}}})["created"]["b"]["id"],
        "FileNode": good(ALEX, FILES, "FileNode/set", {"accountId": alex, "create": {
            "f": {"name": "Plans", "parentId": None}}})["created"]["f"]["id"],
    }
    calendar = good(DEVON, CAL, "Calendar/get", {"accountId": devon})["list"][0]["id"]
    book = good(DEVON, BOOK, "AddressBook/get", {"accountId": devon})["list"][0]["id"]
    good(DEVON, CAL, "CalendarEvent/set", {"accountId": devon, "create": {"e": {
        "@type": "Event", "calendarIds": {calendar: True}, "title": "Busy", "start": "2030-01-07T10:00:00",
        "duration": "PT1H", "timeZone": "Etc/UTC"}}})
    share(DEVON, "Calendar", calendar, ALEX, READ["Calendar"])
    share(DEVON, "AddressBook", book, ALEX, {"mayRead": True, "mayWrite": True, "mayShare": True})
    share(DEVON, "AddressBook", book, EMERY, READ["AddressBook"])
    print("ok    an administrator shares a calendar and an address book across the organisations")

    def leaks(what, told_apart, stock=True):
        """What alex can tell about a stranger: everything upstream, nothing patched. `stock`
        is False for a path that tells nothing upstream either."""
        want = STOCK and stock
        expect(bool(told_apart) is want,
               f"{what}: {'tells a stranger from nobody' if told_apart else 'says nothing'}"
               + ("" if bool(told_apart) is want else f" (want {'a leak' if want else 'nothing'})"))

    def same(ask_about, stranger=EMERY):
        """Whether the answers for a stranger and for nobody differ but for the name asked."""
        def scrub(who):
            text = json.dumps(ask_about(who), sort_keys=True)
            for own_name in (who, urllib.parse.quote(who, safe=""), who.replace("@", "%40"),
                             f"_{number(ids[who])}/", f'"{ids[who]}"', f"id {ids[who]} ", f'account {ids[who]}"'):
                text = text.replace(own_name, "<asked>")
            return text
        return scrub(stranger) == scrub(NOBODY)

    # ---- JMAP principals
    def principals(who, args):
        name, body = ask(who, PRINCIPALS, "Principal/get",
                         {"accountId": ids[who], "properties": ["id", "name", "description"], **args})
        return sorted(x["name"] for x in body["list"]) if name == "Principal/get" else [name]

    def found(who, flt):
        name, body = ask(who, PRINCIPALS, "Principal/query", {"accountId": ids[who], "filter": flt})
        if name != "Principal/query":
            raise SystemExit(f"Principal/query {flt}: {name} {json.dumps(body)}")
        return set(body["ids"])

    strangers = {ids[EMERY], ids[FINLEY]}
    listed = principals(ALEX, {"ids": None})
    leaks("Principal/get without ids", {EMERY, FINLEY} & set(listed))
    expect({ALEX, BLAIR, CASEY, DESK, DEVON} <= set(listed),
           "  and lists the own organisation, on both its domains, and who shares with alex")
    leaks("Principal/get by a guessed id", principals(ALEX, {"ids": [ids[FINLEY]]}))
    leaks("Principal/get, a stranger's answer against nobody's",
          not same(lambda who: ask(ALEX, PRINCIPALS, "Principal/get", {"accountId": alex, "ids": [ids[who]]}), FINLEY))
    for who in (BLAIR, CASEY, DESK, DEVON):
        expect(principals(ALEX, {"ids": [ids[who]]}) == [who], f"  and answers for {who} by id")
    expect(principals(ALEX, {"ids": [ids[EMERY]]}) == [EMERY],
           "  and names whom an address book alex may share further is shared with")

    leaks("Principal/query without a filter", strangers & found(ALEX, None))
    leaks("Principal/query by type", strangers & found(ALEX, {"type": "individual"}))
    leaks("Principal/query by text", ids[FINLEY] in found(ALEX, {"text": "Finley"}))
    leaks("Principal/query by name", ids[FINLEY] in found(ALEX, {"name": FINLEY}))
    leaks("Principal/query by email", ids[FINLEY] in found(ALEX, {"email": FINLEY}))
    leaks("Principal/query by account ids", ids[FINLEY] in found(ALEX, {"accountIds": [ids[FINLEY]]}))
    leaks("Principal/query by a negated name",
          strangers & found(ALEX, {"operator": "NOT", "conditions": [{"name": ALEX}]}))
    for who in (BLAIR, CASEY, DESK, DEVON):
        expect(found(ALEX, {"name": who}) == {ids[who]}, f"  and finds {who} by address")
    expect(ids[CASEY] in found(ALEX, {"text": "Casey"}), "  and finds the other domain's people by text")

    window = {"utcStart": "2030-01-07T00:00:00Z", "utcEnd": "2030-01-08T00:00:00Z"}

    def availability(who, about):
        return ask(who, PRINCIPALS, "Principal/getAvailability", {"accountId": ids[who], "id": ids[about], **window})

    leaks("Principal/getAvailability", not same(lambda who: availability(ALEX, who), FINLEY))
    for who in (BLAIR, CASEY):
        name, body = availability(ALEX, who)
        expect(name == "Principal/getAvailability" and body["list"] == [], f"  and answers for {who}: {name}")
    name, body = availability(ALEX, DEVON)
    expect(name == "Principal/getAvailability" and len(body["list"]) == 1,
           f"  and shows when devon, whose calendar is shared, is busy: {name} {json.dumps(body)[:80]}")

    # ---- JMAP: sharing with, and asking about, an account by id
    def grant(kind, who):
        name, body = ask(ALEX, USING[kind], f"{kind}/set", {"accountId": alex, "update": {
            own[kind]: {f"shareWith/{ids[who]}": READ[kind]}}})
        return [name, body.get("notUpdated") or "granted"] if isinstance(body, dict) else [name, body]

    def revoke(kind, who):
        good(ALEX, USING[kind], f"{kind}/set",
             {"accountId": alex, "update": {own[kind]: {f"shareWith/{ids[who]}": None}}})

    for kind in ("Calendar", "AddressBook", "Mailbox", "FileNode"):
        leaks(f"{kind}/set shareWith", not same(lambda who: grant(kind, who), FINLEY))
        if STOCK:
            revoke(kind, FINLEY)
        for who in (BLAIR, CASEY, DESK, DEVON):
            expect(grant(kind, who)[1] == "granted", f"  and shares a {kind} with {who}")
            revoke(kind, who)
    leaks("Calendar/get with a stranger's accountId",
          not same(lambda who: ask(ALEX, CAL, "Calendar/get", {"accountId": ids[who]}), FINLEY), stock=False)

    # Alex may share devon's address book further: that emery already holds a share is no
    # obstacle, and alex can still not add another stranger.
    name, body = ask(ALEX, BOOK, "AddressBook/set", {"accountId": devon, "update": {
        book: {f"shareWith/{ids[BLAIR]}": READ["AddressBook"]}}})
    expect(not body.get("notUpdated"), f"alex shares devon's address book further with blair: {json.dumps(body)[:120]}")
    name, body = ask(ALEX, BOOK, "AddressBook/set", {"accountId": devon, "update": {
        book: {f"shareWith/{ids[FINLEY]}": READ["AddressBook"]}}})
    leaks("AddressBook/set shareWith on a book shared with alex", not body.get("notUpdated"))

    # ---- A share is not an introduction, and works from the owner's side too.
    expect(principals(DEVON, {"ids": [alex]}) == [ALEX], "devon names alex, whom devon shares with")
    expect(found(DEVON, {"name": ALEX}) == {alex}, "devon finds alex by address")
    leaks("the sharee's organisation, to the owner",
          {BLAIR, CASEY, DESK} & (set(principals(DEVON, {"ids": None}))
                                  | set(principals(DEVON, {"ids": [ids[CASEY], ids[DESK]]}))))
    leaks("the other organisation, to someone who shares nothing",
          {ALEX, BLAIR, CASEY, DESK} & set(principals(FINLEY, {"ids": None})))
    expect({DEVON, EMERY, FINLEY} <= set(principals(FINLEY, {"ids": None})), "  and finley sees finley's own")

    # ---- DAV
    q = lambda who: urllib.parse.quote(who, safe="")  # noqa: E731
    props = ('<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:principal-URL/></D:prop></D:propfind>')
    expect(dav(ALEX, "PROPFIND", f"/dav/pal/_{number(alex)}/", props, Depth="0")[1].count(NAMES[ALEX]) == 1,
           "alex's own principal answers by number")
    for what, path in (("a principal by address", lambda who: f"/dav/pal/{q(who)}/"),
                       ("a principal by number", lambda who: f"/dav/pal/_{number(ids[who])}/"),
                       ("a calendar home", lambda who: f"/dav/cal/{q(who)}/"),
                       ("an address book home", lambda who: f"/dav/card/{q(who)}/"),
                       ("a file home", lambda who: f"/dav/file/{q(who)}/"),
                       ("a scheduling inbox", lambda who: f"/dav/itip/{q(who)}/inbox/")):
        # A number tells nothing upstream: any number alex has no access to is refused alike.
        leaks(f"PROPFIND of {what}",
              not same(lambda who: dav(ALEX, "PROPFIND", path(who), props, Depth="0"), FINLEY),
              stock="number" not in what)
    for path in (f"/dav/cal/{q(FINLEY)}/", f"/dav/cal/{q(FINLEY)}/default/x.ics"):
        nobody = path.replace(q(FINLEY), q(NOBODY))
        for method in ("GET", "DELETE", "PUT", "MKCOL"):
            body = "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n" if method == "PUT" else None
            a, b = dav(ALEX, method, path, body)[0], dav(ALEX, method, nobody, body)[0]
            leaks(f"{method} under a {'calendar home' if path.endswith('/') else 'calendar'} ({a} against {b})", a != b)
    status, body = dav(ALEX, "PROPFIND", f"/dav/cal/{q(DEVON)}/", props, Depth="1")
    expect(status == 207 and "/dav/cal/" + q(DEVON) in body, f"  and the shared calendar's home answers: {status}")
    status, _ = dav(ALEX, "PROPFIND", f"/dav/cal/{q(BLAIR)}/", props, Depth="0")
    expect(status == 403, f"  and a colleague's calendar that is not shared is refused, not hidden: {status}")

    def search(word):
        return dav(ALEX, "REPORT", "/dav/pal/", '<D:principal-property-search xmlns:D="DAV:"><D:property-search>'
                   f"<D:prop><D:displayname/></D:prop><D:match>{word}</D:match></D:property-search>"
                   "<D:prop><D:displayname/></D:prop></D:principal-property-search>", Depth="0")[1]

    leaks("principal-property-search", NAMES[FINLEY] in search("Finley"))
    for who in (BLAIR, CASEY, DEVON):
        expect(NAMES[who] in search(NAMES[who].split()[0]), f"  and finds {who}")
    listing = "".join(dav(ALEX, "PROPFIND", f"/dav/{home}/", props, Depth="1")[1]
                      for home in ("pal", "cal", "card", "file"))
    leaks("the principal, calendar, address book and file listings",
          NAMES[EMERY] in listing or NAMES[FINLEY] in listing, stock=False)
    expect(NAMES[DEVON] in listing, "  and they list devon's shared collections")

    default = dav(ALEX, "PROPFIND", f"/dav/cal/{q(ALEX)}/", props, Depth="1")[1]
    expect(f"/dav/cal/{q(ALEX)}/default/" in default, "alex's calendar is where the next checks expect it")

    def ace(who):
        return dav(ALEX, "ACL", f"/dav/cal/{q(ALEX)}/default/", '<D:acl xmlns:D="DAV:"><D:ace><D:principal>'
                   f"<D:href>/dav/pal/{q(who)}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege>"
                   "</D:grant></D:ace></D:acl>")

    leaks("ACL on a calendar", not same(ace, FINLEY))
    for who in (BLAIR, CASEY, DEVON):
        status, _ = ace(who)
        expect(status == 200, f"  and shares it with {who}: {status}")
    dav(ALEX, "ACL", f"/dav/cal/{q(ALEX)}/default/", '<D:acl xmlns:D="DAV:"/>')

    leaks("calendar-multiget", not same(lambda who: dav(
        ALEX, "REPORT", f"/dav/cal/{q(ALEX)}/default/", '<C:calendar-multiget xmlns:D="DAV:" '
        'xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop>'
        f"<D:href>/dav/cal/{q(who)}/default/x.ics</D:href></C:calendar-multiget>"), FINLEY))
    leaks("COPY to another account", not same(lambda who: dav(
        ALEX, "COPY", f"/dav/cal/{q(ALEX)}/default/", Destination=f"{p.BASE}/dav/cal/{q(who)}/copy/"), FINLEY))

    def freebusy(who):
        return dav(ALEX, "POST", f"/dav/itip/{q(ALEX)}/outbox/", "\r\n".join((
            "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Example//Harness//EN", "METHOD:REQUEST", "BEGIN:VFREEBUSY",
            "UID:freebusy-1", "DTSTAMP:20300101T000000Z", "DTSTART:20300107T000000Z", "DTEND:20300108T000000Z",
            f"ORGANIZER:mailto:{ALEX}", f"ATTENDEE:mailto:{who}", "END:VFREEBUSY", "END:VCALENDAR", "")))[1]

    leaks("free-busy through the scheduling outbox", not same(freebusy, FINLEY))
    for who in (BLAIR, CASEY, DEVON):
        expect("2.0;Success" in freebusy(who), f"  and answers for {who}")
    expect("20300107T100000Z" in freebusy(DEVON), "  and shows when devon is busy")

    # ---- IMAP
    tls = ssl._create_unverified_context()  # the server under test signs its own certificate
    imap = imaplib.IMAP4_SSL("127.0.0.1", IMAPS_PORT, ssl_context=tls)
    imap.login(ALEX, os.environ["HARNESS_USER_PASSWORD"])

    def setacl(who, rights="lr"):
        try:
            return imap.setacl("Projects", who, rights)[0]
        except imaplib.IMAP4.error as e:
            return str(e)

    leaks("IMAP SETACL", setacl(FINLEY) != setacl(NOBODY))
    for who in (BLAIR, CASEY, DEVON):
        expect(setacl(who) == "OK", f"  and shares the mailbox with {who}")
    imap.logout()

    # ---- An administrator
    name, body = ask(None, PRINCIPALS, "Principal/get", {"accountId": alex, "ids": None, "properties": ["name"]})
    expect(name == "Principal/get" and set(NAMES) <= {x["name"] for x in body["list"]},
           "an administrator lists every account")
    name, body = ask(None, PRINCIPALS, "Principal/getAvailability", {"accountId": alex, "id": devon, **window})
    expect(name == "Principal/getAvailability" and len(body["list"]) == 1, "an administrator reads any availability")

    # ---- An existing share across organisations is still its owner's to change and to end.
    for rights, what in (({"mayReadFreeBusy": True}, "changes"), (None, "ends")):
        name, body = ask(DEVON, CAL, "Calendar/set", {"accountId": devon, "update": {
            calendar: {f"shareWith/{alex}": rights}}})
        expect(name == "Calendar/set" and calendar in (body.get("updated") or {}), f"devon {what} the share with alex")

    print(f"\ndirectory ({'stock' if STOCK else 'patched'}): "
          f"{'all as expected' if not FAILURES else f'{len(FAILURES)} differ'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("stock", "patched"):
        raise SystemExit(__doc__)
    STOCK = sys.argv[1] == "stock"
    sys.exit(main())
