#!/usr/bin/env python3
"""The scheduling probe: what the server does with the mail a calendar change sends.

The server writes and queues every scheduling message itself (iMIP): the organizer's invitation,
an attendee's reply. Two claims about that are measured here, never read from source:

  1. A copy of each scheduling message is kept, read, in the Sent mailbox of the account it was
     sent from, addressed to the recipients it went to, and without the RSVP links the
     recipients' own copies carry: those answer as one recipient (patch 0024). Upstream keeps no
     copy anywhere.
  2. A guest an attendee adds to a meeting someone else organizes is sent the organizer's
     invitation, from the attendee (patch 0025). Upstream stores the guest and sends nothing.
     The guest is on another domain, so it is observed through the attendee's Sent copy, which
     is filed only for a message the queue accepted.

The organizer and the attendee are two accounts on the harness domain, so the invitation is
delivered and auto-added to the attendee's calendar like any local invitation. Run through
`run.sh scheduling EXPECT [IMAGE]`, EXPECT being `stock` or `patched`.

Standard library only, and every name and address in it is invented.
"""

import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing)

CAL = p.CAL
MAIL = p.MAIL
PEOPLE = ["organizer", "attendee"]
GUEST = "guest@guests.example.net"
TITLE = "Quarterly planning harnessmarker"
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
        "properties": ["from", "to", "subject", "keywords", "htmlBody", "attachments", "bodyValues"],
        "fetchHTMLBodyValues": True,
    }, "g"], auth=auth(who))["g"]["list"]


def html(msg):
    return "".join(v.get("value", "") for v in (msg.get("bodyValues") or {}).values())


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

    return report(mode)


def report(mode):
    print(f"\nscheduling ({mode}): {'all as expected' if not FAILURES else f'{len(FAILURES)} differ'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("stock", "patched"):
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1]))
