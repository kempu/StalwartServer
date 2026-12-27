#!/usr/bin/env python3
"""The hardening probe: what the server refuses, seen from outside.

Four claims are measured here, never read from source:

  1. Mail whose From address the DMARC check would read as another domain than a mail program
     shows is refused on port 25 (patch 0060). Upstream takes it.
  2. An envelope parameter that decodes to a line break is refused (patch 0062). Upstream takes
     it, and writes the line break into the command it sends to the next server.
  3. A Sieve script that would keep the server busy for minutes is stopped and its message
     delivered to the Inbox, and a regular expression that needs backtracking is refused when
     the script is saved, while one with word boundaries is not (patch 0063).
  4. What TLS negotiates (patch 0064), read from the connection. Submission takes TLS 1.3 with
     SecP384r1MLKEM1024, X25519MLKEM768 or P-384 and nothing else, with a P-384 key. Port 25
     prefers the same, and also takes TLS 1.2, X25519 and P-256 from a sender that has nothing
     better, because that sender would otherwise send its mail unencrypted.

Run through `run.sh hardening EXPECT [IMAGE]`, EXPECT being `stock` or `patched`. It needs an
`openssl` of at least 3.5, the first with ML-KEM.

Standard library only, and every name and address in it is invented.
"""

import os
import smtplib
import ssl
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import probe as p  # noqa: E402  (the search harness's JMAP plumbing and account)

SMTP_PORT = int(os.environ.get("HARNESS_SMTP_PORT", "12525"))
SMTPS_PORT = int(os.environ.get("HARNESS_SMTPS_PORT", "12465"))
SIEVE = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"]
SENDER = "alex.chen@sender.harness.example.org"
# A delivery the script holds up arrives far later than this, or never.
QUIET = 60
# Port 25 takes five connections a second from one address and closes the rest.
PACE = 0.3

FAILURES = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


def message(sender, subject, body="A message the hardening harness sent.\r\n"):
    return (f"From: {sender}\r\nTo: {p.USER}\r\nSubject: {subject}\r\n"
            f"Message-ID: <{uuid.uuid4().hex}@sender.harness.example.org>\r\n"
            f"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}").encode()


def send(raw):
    """Delivers a message and returns the answer to it."""
    time.sleep(PACE)
    with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=60) as s:
        s.ehlo("sender.harness.example.org")
        for code, answer in [s.mail(SENDER), s.rcpt(p.USER)]:
            if code != 250:
                raise SystemExit(f"the envelope was refused: {code} {answer}")
        return s.data(raw)


def check_from(patched):
    code, answer = send(message(f"Alex Chen <{SENDER}>", "an ordinary message"))
    expect(code == 250, f"an ordinary From is accepted ({code})")
    for sender in ["victim@bank.example\x01@sender.harness.example.org",
                   "<victim@bank.example> <alex.chen@sender.harness.example.org>",
                   "victim@bank.example, alex.chen@sender.harness.example.org"]:
        code, answer = send(message(sender, "a misleading message"))
        expect(code == (550 if patched else 250), f"From: {sender!r} is answered {code} {answer!r}")


def check_envelope(patched):
    # Only a signed-in person may use these parameters
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for command in [f"MAIL FROM:<{p.USER}> ENVID=a+0D+0ARSET",
                    f"RCPT TO:<{p.USER}> ORCPT=rfc822;a+0D+0ARSET"]:
        with smtplib.SMTP_SSL("127.0.0.1", SMTPS_PORT, timeout=60, context=context) as s:
            s.login(p.USER, os.environ["HARNESS_USER_PASSWORD"])
            if command.startswith("RCPT"):
                s.mail(p.USER)
            code, answer = s.docmd(command)
            expect(code == (501 if patched else 250), f"{command!r} is answered {code} {answer!r}")


def validate(sess, acc, script):
    """What the server says about a script: None, or why it refuses it."""
    upload = sess["uploadUrl"].replace("{accountId}", acc)
    upload = p.BASE + upload[upload.index("/jmap/"):]
    blob = p.http("POST", upload, script.encode(), "application/sieve")["blobId"]
    error = p.call(SIEVE, ["SieveScript/validate", {"accountId": acc, "blobId": blob}, "v"])["v"].get("error")
    return blob, error and error.get("description")


def check_sieve(patched):
    sess = p.session()
    acc = p.account(sess)

    def rule(pattern):
        return f'require ["regex"]; if header :regex "subject" "{pattern}" {{ discard; }}'

    _, error = validate(sess, acc, rule(r"\\b(sale|offer)s?\\b"))
    expect(error is None, f"a script with word boundaries is accepted ({error})")
    _, error = validate(sess, acc, rule(r"(?=x)(a+)\\1"))
    expect((error is not None) == patched, f"a script that needs backtracking is answered {error!r}")

    script = 'require ["body"]; if body :raw :matches "*' + "?" * 4000 + 'b" { discard; }'
    blob, error = validate(sess, acc, script)
    expect(error is None, f"the slow script is accepted ({error})")
    p.call(SIEVE, ["SieveScript/set", {"accountId": acc, "create": {"s": {"name": "slow", "blobId": blob}},
                                       "onSuccessActivateScript": "#s"}, "s"])
    subject = "slowmarker"
    code, _ = send(message(f"Alex Chen <{SENDER}>", subject, ("a" * 70 + "\r\n") * 60_000))
    expect(code == 250, f"the message for the slow script is accepted ({code})")
    deadline = time.time() + QUIET
    delivered = False
    while not delivered and time.time() < deadline:
        time.sleep(1)
        delivered = bool(p.call(p.MAIL, ["Email/query", {"accountId": acc, "filter": {"subject": subject}}, "q"])
                         ["q"]["ids"])
    expect(delivered == patched, f"the slow script's message is delivered within {QUIET} s: {delivered}")


def handshake(port, *options):
    """The version and group a connection ends up with, or None when it is refused."""
    command = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", *options]
    if port == SMTP_PORT:
        command += ["-starttls", "smtp"]
    time.sleep(PACE)
    done = subprocess.run(command, input=b"QUIT\r\n", capture_output=True, timeout=60)
    out = done.stdout.decode("utf-8", "replace")
    if "BEGIN CERTIFICATE" not in out:
        reason = done.stderr.decode("utf-8", "replace")
        if " alert " not in reason:
            raise SystemExit(f"port {port} did not answer the handshake: {reason}")
        return None
    lines = [line.strip() for line in out.splitlines()]
    group = next((line.split(":", 1)[1].replace("ECDH,", "").split(",")[0].strip() for line in lines
                  if line.startswith(("Negotiated TLS1.3 group:", "Peer Temp Key:", "Server Temp Key:"))), "?")
    version = next((line.split(",")[1].strip() if line.startswith("New,") else "" for line in lines
                    if line.startswith("New,")), "?")
    return version, group


def check_tls(patched):
    for port, name in [(SMTPS_PORT, "submission"), (SMTP_PORT, "port 25")]:
        is_mx = port == SMTP_PORT
        for group in ["SecP384r1MLKEM1024", "X25519MLKEM768", "secp384r1", "x25519", "prime256v1"]:
            got = handshake(port, "-groups", group)
            if patched:
                allowed = is_mx or group not in ("x25519", "prime256v1")
            else:
                allowed = group != "SecP384r1MLKEM1024"
            expect((got is not None) == allowed, f"{name}: {group} alone gives {got}")
        got = handshake(port, "-groups", "x25519:prime256v1:secp384r1:SecP384r1MLKEM1024")
        expect(got is not None and (not patched or got[1] == "SecP384r1MLKEM1024"),
               f"{name}: a client that puts it last gives {got}")
        got = handshake(port, "-groups", "x25519:secp384r1")
        expect(got is not None and (not patched or "384" in got[1]), f"{name}: x25519 and P-384 give {got}")
        got = handshake(port, "-tls1_2")
        expect((got is not None) == (is_mx or not patched), f"{name}: TLS 1.2 gives {got}")

    pem = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{SMTPS_PORT}"], input=b"",
                         capture_output=True, timeout=60).stdout
    text = subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem, capture_output=True,
                          timeout=60).stdout.decode()
    expect(("P-384" in text) == patched, "the fallback certificate has a P-384 key")


def main():
    patched = {"stock": False, "patched": True}[sys.argv[1]]
    p.create_account()
    check_tls(patched)
    check_from(patched)
    check_envelope(patched)
    check_sieve(patched)
    if FAILURES:
        raise SystemExit(f"{len(FAILURES)} check(s) failed")
    print("all checks passed")


if __name__ == "__main__":
    main()
