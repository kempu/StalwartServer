#!/usr/bin/env python3
"""The hardening probe: what the server refuses, seen from outside.

Seven claims are measured here, never read from source:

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
  5. A message from outside does not make the server use memory out of proportion to it
     (patch 0065). The container has 1280 MB. Upstream dies of one message of 2 MB with nested
     parts, or of one near the size limit with a long address list or a text of short words.
  6. Nor does what someone sends without finishing it or signing in (patch 0066): messages
     without an end on port 25, literals on the IMAP and ManageSieve ports, HTTP requests.
     Ordinary mail is taken meanwhile, and large mail again after a minute. Upstream dies of
     eleven such messages, or of fourteen such literals. It also dies of twenty messages of
     40 MB that are due for delivery at the same moment.
  7. A script of the administrator's that refuses mail reads all of a large message (patch 0067),
     as upstream's does.

Run through `run.sh hardening EXPECT [IMAGE]`, EXPECT being `stock` or `patched`. It needs an
`openssl` of at least 3.5, the first with ML-KEM.

Standard library only, and every name and address in it is invented.
"""

import datetime
import json
import os
import resource
import select
import smtplib
import socket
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
HTTP_PORT = int(os.environ.get("HARNESS_HTTP_PORT", "18080"))
IMAPS_PORT = int(os.environ.get("HARNESS_IMAPS_PORT", "12993"))
SIEVE_PORT = int(os.environ.get("HARNESS_SIEVE_PORT", "12419"))
# Port 25 takes five connections a second from one address and closes the rest.
PACE = 0.3
MB = 1024 * 1024
# Just below the 100 MB a message may have
LARGEST = 99 * MB

FAILURES = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        FAILURES.append(what)


def message(sender, subject, body="A message the hardening harness sent.\r\n"):
    return (f"From: {sender}\r\nTo: {p.USER}\r\nSubject: {subject}\r\n"
            f"Message-ID: <{uuid.uuid4().hex}@sender.harness.example.org>\r\n"
            f"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}").encode()


def send(raw, sender=SENDER, timeout=60):
    """Delivers a message and returns the answer to it."""
    time.sleep(PACE)
    with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=timeout) as s:
        s.ehlo("sender.harness.example.org")
        for code, answer in [s.mail(sender), s.rcpt(p.USER)]:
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

    patterns = ", ".join('"*' + "?" * (4000 - i) + 'b"' for i in range(20))
    script = f'require ["body"]; if body :raw :matches [{patterns}] {{ discard; }}'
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
        try:
            delivered = bool(p.call(p.MAIL, ["Email/query", {"accountId": acc, "filter": {"subject": subject}}, "q"])
                             ["q"]["ids"])
        except OSError:
            # Upstream's server may answer nobody while the script runs
            pass
    expect(delivered == patched, f"the slow script's message is delivered within {QUIET} s: {delivered}")


def check_system_script():
    """A script that refuses mail must not run out of budget, because then the mail is accepted."""
    script = ('require ["body", "regex", "reject"]; '
              'if body :content "" :regex "BEGIN[a-z ]{20,42}END" { reject "550 5.7.1 found"; stop; }')
    p.call(p.ADMIN, ["x:SieveSystemScript/set", {"create": {"s": {
        "name": "refuses", "description": "harness", "isActive": True, "contents": script}}}, "s"], auth=p.ADMIN_AUTH)

    def at_data(rule):
        p.call(p.ADMIN, ["x:MtaStageData/set", {"update": {"singleton": {"script": rule}}}, "m"], auth=p.ADMIN_AUTH)
        restart()

    at_data({"match": {"0": {"if": "is_empty(authenticated_as)", "then": "'refuses'"}}, "else": "false"})
    text = fill("words and more words\r\n", 90 * MB)
    for end, want in [("", 250), ("BEGIN" + "x" * 30 + "END\r\n", 550)]:
        started = time.time()
        code, answer = send(message(f"Alex Chen <{SENDER}>", "a large message", text + end), timeout=300)
        expect(code == want, f"the administrator's script answers 90 MB {'with' if end else 'without'} what it "
                             f"looks for {code} {answer[:60]!r} in {time.time() - started:.0f} s")
    at_data({"match": {}, "else": "false"})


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


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120).stdout.strip()


def container():
    project = os.environ.get("COMPOSE_PROJECT_NAME", "stalwart-search-harness")
    found = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
                   "--filter", "label=com.docker.compose.service=stalwart")
    if not found:
        raise SystemExit(f"no server container in the compose project {project}")
    return found


def restart():
    """Starts the server afresh, so its peak memory is that of what comes next."""
    docker("restart", "-t", "2", container())
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            with smtplib.SMTP("127.0.0.1", SMTP_PORT, timeout=5) as s:
                s.ehlo("sender.harness.example.org")
                return
        except OSError:
            time.sleep(1)
    raise SystemExit("the server does not start again")


def peak():
    """The most memory the server has used since it started, in MB, or None when it is gone."""
    if not json.loads(docker("inspect", container()))[0]["State"]["Running"]:
        return None
    return int(docker("exec", container(), "cat", "/sys/fs/cgroup/memory.peak")) // MB


def crafted(fields="", content_type="text/plain; charset=utf-8", body="x\r\n"):
    return (f"From: Alex Chen <{SENDER}>\r\nSubject: a crafted message\r\n"
            f"Message-ID: <{uuid.uuid4().hex}@sender.harness.example.org>\r\n{fields}"
            f"Content-Type: {content_type}\r\n\r\n{body}").encode()


def fill(line, size):
    return line * (size // len(line))


def check_memory(patched):
    attached = "Content-Type: message/rfc822\r\n\r\n"
    addresses = "To: " + fill("a," * 30 + "\r\n ", LARGEST) + "a@example.com\r\n"
    refused, taken = 550, 250
    for what, expected, raw in [
        ("nested messages, 2 MB", refused,
         crafted(content_type="message/rfc822", body=fill(attached, 2 * MB) + "Subject: x\r\n\r\nx\r\n")),
        ("an address list", refused, crafted(addresses)),
        ("an address list in an attached message", refused,
         crafted(content_type="message/rfc822", body=f"Subject: x\r\n{addresses}\r\nx\r\n")),
        ("empty parts", refused,
         crafted(content_type="multipart/mixed; boundary=b", body=fill("--b\r\n\r\n", LARGEST) + "--b--\r\n")),
        ("a text of short words", taken, crafted(body=fill("a " * 30 + "\r\n", LARGEST))),
        ("an attachment", taken, crafted(content_type="application/octet-stream", body=fill("QUJD" * 18 + "\r\n", LARGEST))),
    ]:
        restart()
        try:
            # The number of messages one sender may send in an hour is limited
            answer = send(raw, f"alex.chen@{uuid.uuid4().hex[:8]}.harness.example.org", 300)[0]
        except (smtplib.SMTPServerDisconnected, ConnectionError):
            answer = None
        # What was taken in is delivered and indexed; a server that dies takes a moment to be gone
        time.sleep(15 if answer == taken else 5)
        used = peak()
        print(f"      {what}: answered {answer}, peak memory {used} MB")
        if patched:
            expect(answer == expected and used is not None and used < 1100, f"{what}: the server stays up")
        elif what != "an attachment":
            expect(used is None, f"{what}: the server dies")
    if patched:
        code, _ = send(message(f"Alex Chen <{SENDER}>", "after the crafted messages"))
        expect(code == 250, f"an ordinary message is still accepted ({code})")


def connect(port, tls):
    s = socket.create_connection(("127.0.0.1", port), timeout=60)
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        s = context.wrap_socket(s)
    return s


def answers(s, *lines):
    """Sends lines one after the other and returns the answers' first lines."""
    out = []
    for line in lines:
        s.sendall(line)
        answer = s.recv(4096).decode()
        if not answer:
            raise ConnectionError("the server closed the connection")
        out.append(answer.splitlines()[0])
    return out


def begin(body, command=b"DATA\r\n"):
    """A session on port 25 that has sent `body` but not the end of it."""
    time.sleep(PACE)
    s = connect(SMTP_PORT, False)
    s.recv(4096)
    sender = f"alex.chen@{uuid.uuid4().hex[:8]}.harness.example.org"
    envelope = answers(s, b"EHLO sender.harness.example.org\r\n", f"MAIL FROM:<{sender}>\r\n".encode(),
                       f"RCPT TO:<{p.USER}>\r\n".encode())
    if not envelope[-1].startswith("250"):
        raise SystemExit(f"the envelope was refused: {envelope}")
    if command == b"DATA\r\n":
        answers(s, command)
        s.sendall(body)
    else:
        s.sendall(command + body)
    return s


def check_unfinished(patched):
    """Many who send much and never finish it, on each port that anyone can reach."""
    def hold(what, count, open_one):
        restart()
        held = []
        for _ in range(count):
            try:
                held.append(open_one())
            except OSError:
                pass  # The server has closed it, or is gone
        time.sleep(3)
        used = peak()
        print(f"      {what}: {len(held)} of {count} connections held, peak memory {used} MB")
        expect(used is not None and used < 1100 if patched else used is None,
               f"{what}: the server {'stays up' if patched else 'dies'}")
        return held

    # An address that sends such things would be banned
    p.call(p.ADMIN, ["x:AllowedIp/set", {"create": {
        str(i): {"address": net} for i, net in enumerate(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    }}, "a"], auth=p.ADMIN_AUTH)
    literal = b"a" * (40 * MB)
    def imap():
        s = connect(IMAPS_PORT, True)
        s.recv(4096)
        s.sendall(b"a LOGIN {%d+}\r\n" % len(literal) + literal)
        return s
    def sieve():
        s = connect(SIEVE_PORT, False)
        s.recv(4096)
        s.sendall(b'AUTHENTICATE "PLAIN" {%d+}\r\n' % len(literal) + literal)
        return s
    hold("literals on the IMAP port", 20, imap)
    hold("literals on the ManageSieve port", 20, sieve)
    def http():
        s = connect(HTTP_PORT, False)
        s.sendall(b"POST /api/auth HTTP/1.1\r\nHost: harness.example.org\r\nContent-Length: 1048000\r\n\r\n"
                  + b" " * 1_040_000)
        return s
    hold("bodies on the HTTP port", 1000, http)

    body = message(f"Alex Chen <{SENDER}>", "an unfinished message", fill("QUJD" * 18 + "\r\n", LARGEST))
    started = time.time()
    held = hold("messages on port 25", 14, lambda: begin(body))
    if not patched:
        return
    code, _ = send(message(f"Alex Chen <{SENDER}>", "an ordinary message meanwhile", "x\r\n" * 60_000))
    expect(code == 250, f"an ordinary message is accepted meanwhile ({code})")
    # The last ones found no room. They are told when they finish, and the session goes on
    expect(answers(held[-1], b"\r\n.\r\n", b"NOOP\r\n", b"DATA\r\n") ==
           ["452 4.3.1 Too many large messages at once, try again later.", "250 2.0.0 OK",
            "503 5.5.1 MAIL is required first."], "a message without room is refused as a whole")
    # Nothing of a message is taken when one of its chunks was refused
    size = 70 * MB
    chunked = begin(body[:size], b"BDAT %d\r\n" % size)
    expect(answers(chunked, b"", b"BDAT 3 LAST\r\nx\r\n", b"RSET\r\n") ==
           ["452 4.3.1 Too many large messages at once, try again later.", "503 5.5.1 MAIL is required first.",
            "250 2.0.0 OK"], "a message with a refused chunk is refused as a whole")
    # The ones that keep the room lose it after a minute
    time.sleep(max(0, 75 - (time.time() - started)))
    # One that is given up makes room at once, also when its connection stays open
    given_up, codes = [], []
    for _ in range(3):
        given_up.append(begin(body, b"BDAT %d\r\n" % len(body)))
        codes += [answer[:3] for answer in answers(given_up[-1], b"", b"RSET\r\n")]
    expect(codes == ["250"] * 6, f"three messages of the largest size are received and given up ({codes})")
    code, _ = send(crafted(content_type="application/octet-stream", body=fill("QUJD" * 18 + "\r\n", LARGEST)),
                   timeout=300)
    expect(code == 250, f"a message of the largest size is accepted again ({code})")
    used = peak()
    expect(used is not None and used < 1100, f"the server stays up ({used} MB)")


def check_connections(patched):
    """The HTTP port takes 64 KB of header fields at most, and 3072 connections."""
    restart()
    s = connect(HTTP_PORT, False)
    s.sendall(b"GET / HTTP/1.1\r\nHost: harness.example.org\r\n" + (b"X-A: " + b"a" * 1995 + b"\r\n") * 40 + b"\r\n")
    answer = s.recv(4096).decode().split("\r\n")[0]
    expect((" 431 " in answer) is patched, f"80 KB of header fields {'are refused' if patched else 'are taken'}: {answer}")

    count = 3200
    held = [connect(HTTP_PORT, False) for _ in range(count)]
    time.sleep(5)
    poll = select.poll()
    for s in held:
        poll.register(s, select.POLLIN)
    closed = len(poll.poll(0))
    expect(closed >= count - 3072 if patched else closed == 0, f"{closed} of {count} connections are closed at once")
    code, _ = send(message(f"Alex Chen <{SENDER}>", "an ordinary message meanwhile", "x\r\n" * 60_000))
    expect(code == 250, f"an ordinary message is accepted meanwhile ({code})")
    for s in held:
        s.close()


def check_deliveries(patched):
    """Large messages that are due at the same moment, as after a restart with a full queue."""
    count = 20
    restart()
    # Without the slow script, which is not what is measured here
    p.call(SIEVE, ["SieveScript/set", {"accountId": p.account(p.session()), "onSuccessDeactivateScript": True}, "s"])
    due = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=90)
    raw = (message(p.USER, "a large message").replace(b"utf-8", b"iso-8859-1")
           + fill("\xff" * 60 + "\r\n", 40 * MB).encode("latin-1"))
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for _ in range(count):
        with smtplib.SMTP_SSL("127.0.0.1", SMTPS_PORT, timeout=60, context=context) as s:
            s.login(p.USER, os.environ["HARNESS_USER_PASSWORD"])
            s.docmd("MAIL", f"FROM:<{p.USER}> HOLDUNTIL={due:%Y-%m-%dT%H:%M:%SZ}")
            s.rcpt(p.USER)
            code, _ = s.data(raw)
            if code != 250:
                raise SystemExit(f"a large message was not queued: {code}")
    time.sleep(max(0, due.timestamp() - time.time()) + 45)
    used = peak()
    print(f"      {count} large deliveries at once: peak memory {used} MB")
    expect(used is not None and used < 1100 if patched else used is None,
           f"{count} large deliveries at once: the server {'stays up' if patched else 'dies'}")


def main():
    patched = {"stock": False, "patched": True}[sys.argv[1]]
    # For the connections held open at the same time
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    p.create_account()
    check_tls(patched)
    check_from(patched)
    check_envelope(patched)
    check_memory(patched)
    check_unfinished(patched)
    check_connections(patched)
    check_sieve(patched)
    check_system_script()
    # Last: a server that dies of the deliveries does so again after every restart
    check_deliveries(patched)
    if FAILURES:
        raise SystemExit(f"{len(FAILURES)} check(s) failed")
    print("all checks passed")


if __name__ == "__main__":
    main()
