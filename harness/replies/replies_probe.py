#!/usr/bin/env python3
"""The replies probe: whose answer to a conversation the spam filter trusts and learns from.

A message the filter calls spam stays in the Inbox when it answers something the recipient
sent, and is kept as a sample of good mail (SpamSettings.trustReplies and
SpamClassifier.learnHamFromReply, both on by default). What makes a message an answer is a
Message-ID and a subject in its headers, which anyone who has seen the conversation can write.
So the sender has to be authenticated too, as it has to be for a contact.

The spam threshold is set below every score, so the filter calls each message spam and only
trust keeps one in the Inbox. Mail arrives over SMTP, from this harness's own DNS: one domain
passes DMARC, nothing else does. Measured on a running server, never read from source:

  1. FORGED. A reply in the partner's name from somewhere else, which fails DMARC.
  2. UNKNOWN. A reply from a domain that has no DMARC record.
     Patched, both go to Junk and nothing is learned from them; upstream trusts both.
  3. PARTNER. A reply from the partner, which passes DMARC: Inbox, and learned from.
  4. UNRELATED. Mail from the partner that answers nothing: Junk, not learned from. So it is
     the conversation that is trusted in 3, not the partner.

Run through `run.sh replies EXPECT [IMAGE]`, EXPECT being `stock` or `patched`.

Standard library only, and every name and address in it is invented.
"""

import os
import smtplib
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing and account)

SMTP_PORT = int(os.environ.get("HARNESS_SMTP_PORT", "12525"))
PARTNER = "sam@partner.example.com"
UNKNOWN = "riley@unknown.example.net"
SENT_ID = f"project-alpha-plan@{p.DOMAIN}"
SUBJECT = "Project Alpha plan"

FAILURES = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


def admin(method, args):
    return p.call(p.ADMIN, [method, args, "c"], auth=p.ADMIN_AUTH)["c"]


def deliver(tag, from_, envelope, answers):
    raw = (f"From: {from_}\r\nTo: {p.USER}\r\nSubject: {'Re: ' + SUBJECT if answers else 'An offer'}\r\n"
           f"Message-ID: <{tag}@{envelope.split('@')[1]}>\r\n"
           + (f"In-Reply-To: <{SENT_ID}>\r\nReferences: <{SENT_ID}>\r\n" if answers else "")
           + "Date: Mon, 07 Jan 2030 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n\r\n"
           f"Delivered by the replies harness: {tag}.\r\n").encode()
    with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=120) as s:
        s.sendmail(envelope, [p.USER], raw)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("stock", "patched"):
        raise SystemExit(__doc__)
    patched = sys.argv[1] == "patched"

    p.create_account()
    acc = p.account(p.session())
    admin("x:SpamSettings/set", {"update": {"singleton": {"scoreSpam": -100, "spamFilterRulesUrl": None}}})
    # Its server's name does not resolve here, and settings with an unknown host do not load.
    admin("x:SpamPyzor/set", {"update": {"singleton": {"enable": False}}})
    admin("x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}})

    boxes = p.call(p.MAIL, ["Mailbox/get", {"accountId": acc, "properties": ["role"]}, "m"])["m"]["list"]
    roles = {b["id"]: b["role"] for b in boxes}
    sent = next(i for i, role in roles.items() if role == "sent")
    blob = p.http("POST", f"{p.BASE}/jmap/upload/{acc}/", (
        f"From: {p.USER}\r\nTo: {PARTNER}\r\nSubject: {SUBJECT}\r\nMessage-ID: <{SENT_ID}>\r\n"
        "Date: Sun, 06 Jan 2030 10:00:00 +0000\r\n\r\nWhat do you think?\r\n").encode(),
        ctype="message/rfc822")["blobId"]
    p.call(p.MAIL, ["Email/import", {"accountId": acc, "emails": {
        "s": {"blobId": blob, "mailboxIds": {sent: True}}}}, "i"])["i"]["created"]["s"]

    def arrived(tag):
        """(mailbox role, X-Spam-Status, whether it joined the conversation) once delivered."""
        for _ in range(60):
            mail = p.call(p.MAIL, ["Email/query", {"accountId": acc}, "q"], ["Email/get", {
                "accountId": acc, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                "properties": ["mailboxIds", "messageId", "threadId", "header:X-Spam-Status:asText"]}, "g"])["g"]["list"]
            mine = next((m for m in mail if m["messageId"][0].split("@")[0] == tag), None)
            if mine:
                thread = next(m["threadId"] for m in mail if m["messageId"] == [SENT_ID])
                return ([roles[b] for b in mine["mailboxIds"]], mine["header:X-Spam-Status:asText"],
                        mine["threadId"] == thread)
            time.sleep(1)
        raise SystemExit(f"{tag} was accepted and never delivered")

    def samples(sender):
        ids = admin("x:SpamTrainingSample/query", {"filter": {}})["ids"]
        listed = admin("x:SpamTrainingSample/get", {"ids": ids})["list"] if ids else []
        return [s["isSpam"] for s in listed if s["from"] == sender]

    # Each message is learned from under its From address, so the forged one is checked before
    # the partner's own arrives.
    for tag, from_, envelope, answers, trusted, what in (
            ("forged", PARTNER, UNKNOWN, True, not patched, "a reply in the partner's name that fails DMARC"),
            ("unknown", UNKNOWN, UNKNOWN, True, not patched, "a reply from a domain without DMARC"),
            ("unrelated", PARTNER, PARTNER, False, False, "mail from the partner that answers nothing"),
            ("partner", PARTNER, PARTNER, True, True, "the partner's own reply, which passes DMARC")):
        before = samples(from_)
        deliver(tag, from_, envelope, answers)
        where, status, joined = arrived(tag)
        learned = samples(from_)[len(before):]
        expect(joined is answers, f"{what}: {'joins' if joined else 'does not join'} the conversation")
        expect((where == ["inbox"]) is trusted and where in (["inbox"], ["junk"]), f"  is put in {where[0]} ({status})")
        expect(learned == ([False] if trusted else []), f"  is {'learned from as good mail' if learned else 'not learned from'}")

    print(f"\nreplies ({sys.argv[1]}): {'all as expected' if not FAILURES else f'{len(FAILURES)} differ'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
