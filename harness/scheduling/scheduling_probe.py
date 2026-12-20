#!/usr/bin/env python3
"""The scheduling probe: what the server does with the mail a calendar change sends.

The server writes and queues every scheduling message itself (iMIP): the organizer's invitation,
an attendee's reply. Five claims about that are measured here, never read from source:

  1. A copy of each scheduling message is kept, read, in the Sent mailbox of the account it was
     sent from, addressed to the recipients it went to, and without the RSVP links the
     recipients' own copies carry: those answer as one recipient (patch 0024). Upstream keeps no
     copy anywhere.
  2. A guest an attendee adds to a meeting someone else organizes is sent the organizer's
     invitation, from the attendee (patch 0025). Upstream stores the guest and sends nothing.
     The guest is on another domain, so it is observed through the attendee's Sent copy, which
     is filed only for a message the queue accepted.
  3. Notes written as HTML reach the guests (patch 0026). A JMAP client that sets
     `descriptionContentType: "text/html"` stores the notes as a STYLED-DESCRIPTION alone, which
     most mail programs do not read. The invitation and every update carry a plain-text
     DESCRIPTION too, and an edit of the notes alone sends the guests an update. Upstream sends
     the STYLED-DESCRIPTION only, and nothing at all for a notes-only edit.
  4. What the message is branded with (patch 0027): its inline logo is the Work Suite wordmark,
     byte for byte the `resources/brand/logo.png` the patch adds, and its calendar object's
     PRODID names Work Suite. Upstream embeds its own logo and names itself in PRODID.
  5. The meeting link reaches calendars that read no CONFERENCE (patch 0028). A JMAP client
     keeps the link in `virtualLocations`, which the server writes as an RFC 7986 CONFERENCE,
     and Google Calendar, Outlook and Apple Calendar read none. The invitation's DESCRIPTION
     carries the link after the notes, marked DERIVED, and its CONFERENCE has `VALUE=URI`; the
     attendee's own event keeps the link in `virtualLocations` alone, not again in its notes or
     its locations. Upstream sends the CONFERENCE alone, without `VALUE=URI`.

The organizer and the attendee are two accounts on the harness domain, so the invitation is
delivered and auto-added to the attendee's calendar like any local invitation. Run through
`run.sh scheduling EXPECT [IMAGE]`, EXPECT being `stock` or `patched`.

Standard library only, and every name and address in it is invented.
"""

import hashlib
import json
import os
import re
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing)

CAL = p.CAL
MAIL = p.MAIL
PEOPLE = ["organizer", "attendee"]
GUEST = "guest@guests.example.net"
TITLE = "Quarterly planning harnessmarker"
NOTES_TITLE = "Design review notesmarker"
NOTES_BEFORE = "<p>Agenda</p>"
NOTES_AFTER = "<p>Agenda</p><p>Bring the <b>figures</b> &amp; slides</p>"
NOTES_TEXT = "Bring the figures & slides"
LINK_TITLE = "Supplier call linkmarker"
LINK = "https://meet.example.net/abc-defg-hij"
# sha256 of the logo patch 0027 adds (resources/brand/logo.png). Redraw the logo, update this.
LOGO_SHA256 = "652244931bdbc37301b711a6949b1ae4b7913bc0594b8fdd12498fa2d8b57372"
PRODID = "-//Kempu//Work Suite//EN"
# How long a stock run waits to be sure nothing arrives. A patched run stops as soon as it does.
QUIET = 25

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
        p.call(p.ADMIN, ["x:Account/set", {"create": {"a": {
            "@type": "User", "name": who, "domainId": domain,
            "credentials": {"0": {"@type": "Password", "secret": os.environ["HARNESS_USER_PASSWORD"]}},
        }}}, "a"], auth=p.ADMIN_AUTH)


def account(who):
    return p.http("GET", f"{p.BASE}/jmap/session", auth=auth(who))["primaryAccounts"]["urn:ietf:params:jmap:mail"]


def mailbox(who, acc, role):
    boxes = p.call(MAIL, ["Mailbox/get", {"accountId": acc, "properties": ["role"]}, "m"], auth=auth(who))["m"]["list"]
    return next(b["id"] for b in boxes if b.get("role") == role)


def messages(who, acc, box):
    """Every message in one mailbox, with what the checks read."""
    ids = p.call(MAIL, ["Email/query", {"accountId": acc, "filter": {"inMailbox": box}, "collapseThreads": False}, "q"],
                 auth=auth(who))["q"]["ids"]
    if not ids:
        return []
    return p.call(MAIL, ["Email/get", {
        "accountId": acc, "ids": ids,
        "properties": ["from", "to", "subject", "keywords", "htmlBody", "attachments", "bodyValues",
                       "bodyStructure"],
        "fetchHTMLBodyValues": True,
    }, "g"], auth=auth(who))["g"]["list"]


def html(msg):
    return "".join(v.get("value", "") for v in (msg.get("bodyValues") or {}).values())


def calendar_object(who, acc, msg):
    """The text/calendar part a scheduling message carries, unfolded, or None."""
    part = next((a for a in msg.get("attachments") or []
                 if (a.get("type") or "").startswith(("text/calendar", "application/ics"))), None)
    if part is None:
        return None
    raw = download(who, acc, part["blobId"], "invite.ics")
    return raw.decode("utf-8", "replace").replace("\r\n ", "").replace("\r\n\t", "")


def download(who, acc, blob_id, name):
    req = urllib.request.Request(f"{p.BASE}/jmap/download/{acc}/{blob_id}/{name}",
                                 headers={"Authorization": auth(who)})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def inline_images(part):
    """Every image part of a message's body structure, depth first."""
    found = [part] if (part.get("type") or "").startswith("image/") else []
    for sub in part.get("subParts") or []:
        found += inline_images(sub)
    return found


def prodid(ics):
    found = re.search(r"^PRODID:(.*)$", ics or "", re.MULTILINE)
    return found.group(1).strip() if found else None


def descriptions(ics):
    """The DESCRIPTION lines of a calendar object (not STYLED-DESCRIPTION)."""
    return re.findall(r"^DESCRIPTION[;:].*$", ics or "", re.MULTILINE)


def sequence(ics):
    found = re.search(r"^SEQUENCE:(\d+)", ics or "", re.MULTILINE)
    return int(found.group(1)) if found else 0


def rsvp_links(text):
    return re.findall(r'href="([^"]*rsvp[^"]*)"', text, re.IGNORECASE)


def wait(what, fetch, done, patched):
    """Poll until `done(fetch())`; a stock run waits out QUIET and returns what is there."""
    deadline = time.time() + (90 if patched else QUIET)
    got = fetch()
    while time.time() < deadline and not done(got):
        time.sleep(2)
        got = fetch()
    if patched and not done(got):
        print(f"      (timed out waiting for {what})")
    return got


def participant(email, roles, status, reply):
    return {"@type": "Participant", "name": email.split("@")[0].title(), "email": email,
            "calendarAddress": f"mailto:{email}", "roles": roles,
            "participationStatus": status, "expectReply": reply}


def main(mode):
    patched = mode == "patched"
    create_people()
    org, att = account("organizer"), account("attendee")
    org_sent, att_sent = mailbox("organizer", org, "sent"), mailbox("attendee", att, "sent")
    att_inbox = mailbox("attendee", att, "inbox")
    cal = p.call(CAL, ["Calendar/get", {"accountId": org, "properties": ["id"]}, "c"],
                 auth=auth("organizer"))["c"]["list"][0]["id"]

    # The organizer invites the attendee.
    p.call(CAL, ["CalendarEvent/set", {"accountId": org, "sendSchedulingMessages": True, "create": {"e": {
        "@type": "Event", "calendarIds": {cal: True}, "title": TITLE,
        "start": "2027-03-01T10:00:00", "duration": "PT1H", "timeZone": "Europe/Berlin",
        "organizerCalendarAddress": f"mailto:{addr('organizer')}",
        "participants": {
            "me": participant(addr("organizer"), {"owner": True, "attendee": True}, "accepted", False),
            "p0": participant(addr("attendee"), {"attendee": True}, "needs-action", True),
        },
    }}}, "s"], auth=auth("organizer"))

    inbox = wait("the invitation in the attendee's Inbox", lambda: messages("attendee", att, att_inbox),
                 lambda got: any(TITLE in (m.get("subject") or "") for m in got), True)
    invite = next((m for m in inbox if TITLE in (m.get("subject") or "")), None)
    expect(invite is not None, "the attendee receives the invitation (the baseline: delivery works)")
    if invite is None:
        return report(mode)
    links = rsvp_links(html(invite))
    print(f"      the attendee's copy carries {len(links)} RSVP link(s)")

    # 4. What the invitation is branded with.
    images = inline_images(invite.get("bodyStructure") or {})
    digests = [hashlib.sha256(download("attendee", att, i["blobId"], "logo")).hexdigest() for i in images]
    found_prodid = prodid(calendar_object("attendee", att, invite))
    if patched:
        expect(digests == [LOGO_SHA256], f"the invitation's one inline image is the Work Suite logo (found {digests})")
        expect(found_prodid == PRODID, f"its calendar object's PRODID is {PRODID} (found {found_prodid})")
    else:
        print(f"      stock: inline image(s) {digests}, PRODID {found_prodid}")

    # 1. The organizer's Sent.
    sent = wait("the organizer's Sent copy", lambda: messages("organizer", org, org_sent),
                lambda got: len(got) > 0, patched)
    copies = [m for m in sent if TITLE in (m.get("subject") or "")]
    if patched:
        expect(len(copies) == 1, f"the organizer's Sent holds one copy of the invitation (holds {len(copies)})")
        if copies:
            c = copies[0]
            expect([a["email"] for a in c.get("to") or []] == [addr("attendee")],
                   f"  addressed to the attendee: {c.get('to')}")
            expect((c.get("keywords") or {}).get("$seen") is True, "  and marked read")
            expect(any((a.get("type") or "").startswith(("text/calendar", "application/ics"))
                       for a in c.get("attachments") or []), "  carrying the calendar object")
            expect(not rsvp_links(html(c)), f"  with no RSVP link in it (found {rsvp_links(html(c))})")
    else:
        expect(not copies, f"stock keeps no copy in the organizer's Sent (holds {len(copies)})")

    # The invitation reached the attendee's calendar.
    def att_event():
        ids = p.call(CAL, ["CalendarEvent/query", {"accountId": att, "filter": {"title": "Quarterly"}}, "q"],
                     auth=auth("attendee"))["q"]["ids"]
        return ids[0] if ids else None
    event_id = None
    deadline = time.time() + 60
    while time.time() < deadline and not (event_id := att_event()):
        time.sleep(2)
    expect(event_id is not None, "the invitation is in the attendee's calendar")
    if event_id is None:
        return report(mode)
    ev = p.call(CAL, ["CalendarEvent/get", {"accountId": att, "ids": [event_id], "properties": ["participants"]}, "g"],
                auth=auth("attendee"))["g"]["list"][0]
    me = next(k for k, v in ev["participants"].items() if v.get("calendarAddress", "").lower() == f"mailto:{addr('attendee')}")

    # 2. The attendee accepts and adds a guest of their own.
    p.call(CAL, ["CalendarEvent/set", {"accountId": att, "sendSchedulingMessages": True, "update": {event_id: {
        f"participants/{me}/participationStatus": "accepted",
        "participants/guest": participant(GUEST, {"attendee": True}, "needs-action", True),
    }}}, "u"], auth=auth("attendee"))

    def copies_to(got, who):
        return [m for m in got if any(a["email"] == who for a in m.get("to") or [])]
    sent = wait("the attendee's Sent copies", lambda: messages("attendee", att, att_sent),
                lambda got: copies_to(got, addr("organizer")) and copies_to(got, GUEST), patched)
    to_org, to_guest = copies_to(sent, addr("organizer")), copies_to(sent, GUEST)
    if patched:
        expect(len(to_org) == 1, f"the attendee's Sent holds the reply to the organizer ({len(to_org)})")
        expect(len(to_guest) == 1, f"the attendee's Sent holds the invitation to the added guest ({len(to_guest)}): "
                                   "it was queued for the guest")
        if to_guest:
            g = to_guest[0]
            expect([a["email"] for a in g.get("from") or []] == [addr("attendee")],
                   f"  sent from the attendee: {g.get('from')}")
            expect(not rsvp_links(html(g)), "  with no RSVP link in the attendee's copy")
    else:
        expect(not sent, f"stock keeps no copy in the attendee's Sent (holds {len(sent)})")

    notes(patched, org, att, att_inbox, cal)
    meeting_link(patched, org, att, att_inbox, cal)
    return report(mode)


def notes(patched, org, att, att_inbox, cal):
    """3. The organizer writes the notes as HTML, then edits only the notes."""
    created = p.call(CAL, ["CalendarEvent/set", {"accountId": org, "sendSchedulingMessages": True, "create": {"n": {
        "@type": "Event", "calendarIds": {cal: True}, "title": NOTES_TITLE,
        "description": NOTES_BEFORE, "descriptionContentType": "text/html",
        "start": "2027-03-02T10:00:00", "duration": "PT1H", "timeZone": "Europe/Berlin",
        "organizerCalendarAddress": f"mailto:{addr('organizer')}",
        "participants": {
            "me": participant(addr("organizer"), {"owner": True, "attendee": True}, "accepted", False),
            "p0": participant(addr("attendee"), {"attendee": True}, "needs-action", True),
        },
    }}}, "s"], auth=auth("organizer"))
    org_event = created["s"]["created"]["n"]["id"]

    def received():
        return [m for m in messages("attendee", att, att_inbox) if NOTES_TITLE in (m.get("subject") or "")]
    got = wait("the invitation with HTML notes", received, lambda got: len(got) >= 1, True)
    expect(len(got) == 1, f"the attendee receives the invitation with HTML notes ({len(got)})")
    if not got:
        return
    invite_ics = calendar_object("attendee", att, got[0]) or ""
    lines = descriptions(invite_ics)
    if patched:
        expect(len(lines) == 1 and "Agenda" in lines[0],
               f"  its calendar object carries the notes as a plain DESCRIPTION: {lines}")
    else:
        expect(not lines, f"stock: its calendar object carries no DESCRIPTION: {lines}")

    # The invitation reached the attendee's calendar before the organizer edits it.
    def att_event():
        ids = p.call(CAL, ["CalendarEvent/query", {"accountId": att, "filter": {"title": "Design review"}}, "q"],
                     auth=auth("attendee"))["q"]["ids"]
        return ids[0] if ids else None
    event_id = None
    deadline = time.time() + 60
    while time.time() < deadline and not (event_id := att_event()):
        time.sleep(2)
    expect(event_id is not None, "the invitation with HTML notes is in the attendee's calendar")

    # The organizer changes the notes and nothing else.
    p.call(CAL, ["CalendarEvent/set", {"accountId": org, "sendSchedulingMessages": True, "update": {org_event: {
        "description": NOTES_AFTER,
    }}}, "u"], auth=auth("organizer"))

    got = wait("the update for the notes", received, lambda got: len(got) >= 2, patched)
    if not patched:
        expect(len(got) == 1, f"stock sends nothing for a notes-only edit ({len(got) - 1} update(s))")
        return
    expect(len(got) == 2, f"a notes-only edit sends the attendee an update ({len(got) - 1} update(s))")
    if len(got) < 2:
        return
    objects = [(m, calendar_object("attendee", att, m) or "") for m in got]
    update = next(((m, ics) for m, ics in objects if any(NOTES_TEXT in line for line in descriptions(ics))), None)
    expect(update is not None, "  its calendar object carries the new notes as a plain DESCRIPTION: "
                               f"{[descriptions(ics) for _, ics in objects]}")
    if update is not None:
        msg, ics = update
        expect("METHOD:REQUEST" in ics, "  the update is a REQUEST")
        expect(len(descriptions(ics)) == 1, f"  with one DESCRIPTION: {descriptions(ics)}")
        expect(sequence(ics) == sequence(invite_ics),
               f"  and keeps the invitation's sequence ({sequence(invite_ics)} -> {sequence(ics)})")
        expect("figures" in html(msg), "  its email body shows the new notes")

    if event_id is not None:
        ev = wait("the new notes in the attendee's calendar", lambda: p.call(CAL, ["CalendarEvent/get", {
            "accountId": att, "ids": [event_id], "properties": ["description", "descriptionContentType"]}, "g"],
            auth=auth("attendee"))["g"]["list"][0], lambda ev: "figures" in (ev.get("description") or ""), True)
        expect("figures" in (ev.get("description") or "") and ev.get("descriptionContentType") == "text/html",
               f"  the attendee's event holds the new HTML notes: {ev}")


def meeting_link(patched, org, att, att_inbox, cal):
    """5. The organizer invites the attendee to a meeting with a video link and HTML notes."""
    p.call(CAL, ["CalendarEvent/set", {"accountId": org, "sendSchedulingMessages": True, "create": {"v": {
        "@type": "Event", "calendarIds": {cal: True}, "title": LINK_TITLE,
        "description": NOTES_BEFORE, "descriptionContentType": "text/html",
        "virtualLocations": {"v1": {"@type": "VirtualLocation", "name": "Video call", "uri": LINK}},
        "start": "2027-03-03T10:00:00", "duration": "PT1H", "timeZone": "Europe/Berlin",
        "organizerCalendarAddress": f"mailto:{addr('organizer')}",
        "participants": {
            "me": participant(addr("organizer"), {"owner": True, "attendee": True}, "accepted", False),
            "p0": participant(addr("attendee"), {"attendee": True}, "needs-action", True),
        },
    }}}, "s"], auth=auth("organizer"))

    def received():
        return [m for m in messages("attendee", att, att_inbox) if LINK_TITLE in (m.get("subject") or "")]
    got = wait("the invitation with a meeting link", received, lambda got: len(got) >= 1, True)
    expect(len(got) == 1, f"the attendee receives the invitation with a meeting link ({len(got)})")
    if not got:
        return
    ics = calendar_object("attendee", att, got[0]) or ""
    lines = descriptions(ics)
    conference = re.findall(r"^CONFERENCE[;:].*$", ics, re.MULTILINE)
    expect(len(conference) == 1 and LINK in conference[0], f"  its calendar object keeps the CONFERENCE: {conference}")
    if patched:
        expect(len(lines) == 1 and "DERIVED=TRUE" in lines[0] and "Agenda" in lines[0]
               and f"Video call: {LINK}" in lines[0],
               f"  its DESCRIPTION carries the notes, then the link, marked DERIVED: {lines}")
        expect(conference and "VALUE=URI" in conference[0], f"  its CONFERENCE has VALUE=URI: {conference}")
    else:
        expect(not any(LINK in line for line in lines), f"stock: no DESCRIPTION carries the link: {lines}")
        return

    # Matched by title here rather than with a title filter, which asks the search index: what
    # is measured is the event the invitation delivered, not how soon the index has caught up.
    def att_event():
        ids = p.call(CAL, ["CalendarEvent/query", {"accountId": att}, "q"], auth=auth("attendee"))["q"]["ids"]
        evs = p.call(CAL, ["CalendarEvent/get", {"accountId": att, "ids": ids, "properties": ["title"]}, "g"],
                     auth=auth("attendee"))["g"]["list"] if ids else []
        return next((e["id"] for e in evs if e.get("title") == LINK_TITLE), None)
    event_id = None
    deadline = time.time() + 60
    while time.time() < deadline and not (event_id := att_event()):
        time.sleep(2)
    expect(event_id is not None, "the invitation with a meeting link is in the attendee's calendar")
    if event_id is None:
        return
    ev = p.call(CAL, ["CalendarEvent/get", {"accountId": att, "ids": [event_id], "properties": [
        "description", "descriptionContentType", "virtualLocations", "locations"]}, "g"],
        auth=auth("attendee"))["g"]["list"][0]
    links = [v.get("uri") for v in (ev.get("virtualLocations") or {}).values()]
    expect(links == [LINK], f"  the attendee's event holds the link as its video link: {links}")
    expect(LINK not in (ev.get("description") or ""), f"  and not again in its notes: {ev.get('description')!r}")
    expect(not ev.get("locations"), f"  nor in its locations: {ev.get('locations')}")


def report(mode):
    print(f"\nscheduling ({mode}): {'all as expected' if not FAILURES else f'{len(FAILURES)} differ'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("stock", "patched"):
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1]))
