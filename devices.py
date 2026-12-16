"""One expiring invitation and one active transfer per running application."""
from contextlib import closing
import hmac
import os
from pathlib import Path
import secrets
import shutil
import socket
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519

from audit import Ledger
from identities import fingerprint
from transfer import canonical, digest, CIPHERS, METHODS
import wire


class Job:
    def __init__(self, role):
        self.lock = threading.RLock()
        self.done = threading.Event()
        self.decision = threading.Event()
        self.allowed = False
        self.cancelled = threading.Event()
        self.stream = None
        self.info = dict(job=secrets.token_hex(12), stage="starting", role=role, count=0)

    def set(self, **values):
        with self.lock:
            self.info.update(values)

    def snapshot(self):
        with self.lock:
            return self.info.copy()

    def progress(self, count):
        self.ensure_active()
        with self.lock:
            self.info["count"] += count

    def ensure_active(self):
        if self.cancelled.is_set():
            raise ValueError("Transfer cancelled.")

    def decide(self, action):
        with self.lock:
            if action == "accept" and self.info["stage"] == "confirm":
                self.allowed = True
            elif action in ("cancel", "decline") and self.info["stage"] not in ("done","error","saving"):
                self.cancelled.set()
                if self.stream:
                    try:
                        self.stream.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            else:
                raise ValueError("This action is no longer available.")
            self.decision.set()

    def run(self, work, *args):
        try:
            work(self, *args)
        except Exception as exc:
            if self.cancelled.is_set():
                message = "Transfer cancelled or declined."
            elif isinstance(exc, TimeoutError):
                message = "Connection timed out. Check the network and create a new invitation."
            elif isinstance(exc, OSError):
                message = ("Connection interrupted. Check the invitation, private network, firewall "
                           "and free disk space. Check the inbox before retrying.")
            elif type(exc) is ValueError and str(exc).isascii() and len(str(exc)) < 150:
                message = str(exc)
            else:
                message = "Transfer failed validation. Use a new invitation and check both clocks."
            self.set(stage="error", error=message, invite="")
        finally:
            self.stream = None
            self.done.set()


class Device:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.ledger = Ledger(self.folder / "audit.json")
        self.lock = threading.RLock()
        self.job = None

    def status(self):
        with self.lock:
            return self.job.snapshot() if self.job else {"stage":"idle"}

    def start(self, role):
        with self.lock:
            if self.job and not self.job.done.is_set():
                raise ValueError("Finish or cancel the current transfer first.")
            self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.ledger.read()
            self.job = Job(role)
            return self.job

    def action(self, job, action):
        with self.lock:
            if not self.job or self.job.info["job"] != job:
                raise ValueError("Stale request. Check the current transfer.")
            self.job.decide(action)

    def listen(self, ip, name, port=0):
        wire.private_ip(ip)
        wire.check_name(name)
        job = self.start("receive")
        threading.Thread(target=job.run, args=(self._listen,ip,name,port), daemon=True).start()
        return job

    def _listen(self, job, ip, name, port):
        context, pin = wire.server_context(name)
        secret = secrets.token_bytes(16)
        until = time.monotonic() + 300
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((ip, port))
            listener.listen(3)
            listener.settimeout(0.5)
            invite = wire.invitation(ip, listener.getsockname()[1], pin, secret)
            job.set(stage="listening", invite=invite, expires=int(time.time()+300))
            while time.monotonic() < until:
                job.ensure_active()
                try:
                    raw, _ = listener.accept()
                except socket.timeout:
                    continue
                try:
                    raw.settimeout(6)
                    tls = context.wrap_socket(raw, server_side=True)
                    with closing(tls):
                        job.stream = tls
                        if not hmac.compare_digest(wire.read_exact(tls, 16), secret):
                            continue
                        if time.monotonic() >= until:
                            break
                        listener.close()
                        job.set(stage="connecting", invite="")
                        tls.settimeout(30)
                        return self._receive(job, tls, name, pin)
                except OSError:
                    if listener.fileno() == -1:
                        raise
                finally:
                    raw.close()
                    job.stream = None
            raise ValueError("Invitation expired. Create a fresh invitation.")

    def _receive(self, job, tls, name, pin):
        first = wire.read_json(tls)
        meta = first["meta"]
        required = {"version","id","sender","receiver","filename","size","cipher","method","recipient","signer"}
        if (set(meta) != required or meta["version"] != wire.VERSION or meta["recipient"] != pin
                or meta["receiver"] != name or meta["method"] not in METHODS
                or meta["cipher"] not in CIPHERS or len(bytes.fromhex(meta["id"])) != 16):
            raise ValueError("Invalid transfer details.")
        wire.check_file(meta["filename"], meta["size"])
        cert = x509.load_der_x509_certificate(bytes.fromhex(first["cert"]))
        public = wire.validate_cert(cert, meta["sender"], ed25519.Ed25519PublicKey)
        if fingerprint(cert) != meta["signer"]:
            raise ValueError("Sender certificate mismatch.")
        private, encoded = wire.receiver_material(meta["method"])
        wire.send_json(tls, {"key":encoded})
        offer = wire.read_json(tls)
        header = offer["header"]
        wire.verify_offer(meta, header, offer["signature"], public)
        key = wire.unwrap(header, private)
        job.set(stage="confirm", meta=meta, code=digest(canonical(header))[:16].upper())
        if not job.decision.wait(120) or not job.allowed:
            raise ValueError("Approval expired or declined.")
        job.ensure_active()
        inbox = self.folder / "Inbox"
        inbox.mkdir(mode=0o700, exist_ok=True)
        if shutil.disk_usage(inbox).free < meta["size"] + 1024*1024:
            raise ValueError("Insufficient free disk space.")
        target = inbox / meta["filename"]
        if target.exists():
            target = inbox / (secrets.token_hex(4) + "-" + target.name)
        # A partial transfer has no usable file name. Link only after all checks.
        with tempfile.TemporaryDirectory(prefix=".pending-", dir=inbox) as temp:
            part = Path(temp) / "data.part"
            with part.open("xb") as output:
                job.set(stage="receiving")
                wire.send_json(tls, {"status":"accepted"})
                manifest = wire.collect(tls, output, header, key, public, job.progress)
                output.flush()
                os.fsync(output.fileno())
            with job.lock:
                job.ensure_active()
                job.set(stage="saving")
            with self.lock:
                self.ledger.read()
                os.link(part, target)  # fails if a file appeared in the meantime
                try:
                    self.ledger.append("Received", manifest)
                except Exception:
                    target.unlink()
                    raise
        job.set(stage="done", sha256=manifest["sha256"], saved=target.name)
        try:
            wire.send_json(tls, {"received":manifest["sha256"]})
        except OSError:
            pass  # recipient already committed the verified file

    def send(self, source, size, filename, name, invite, cipher, method):
        wire.check_file(filename, size)
        wire.check_name(name)
        wire.parse_invite(invite)
        if cipher not in CIPHERS or method not in METHODS:
            raise ValueError("Choose a supported cipher and key method.")
        job = self.start("send")
        job.run(self._send, source, size, filename, name, invite, cipher, method)
        return job.snapshot()

    def _send(self, job, source, size, filename, name, invite, cipher, method):
        job.set(stage="connecting")
        signer = ed25519.Ed25519PrivateKey.generate()
        cert = wire.certificate(signer, name)
        sock, peer, pin = wire.connect(invite)
        with sock:
            job.stream = sock
            job.ensure_active()
            meta = dict(version=wire.VERSION, id=secrets.token_hex(16), sender=name,
                        receiver=peer, filename=filename, size=size, cipher=cipher,
                        method=method, recipient=pin, signer=fingerprint(cert))
            wire.send_json(sock, {"meta":meta, "cert":cert.public_bytes(ser.Encoding.DER).hex()})
            encoded = wire.read_json(sock)["key"]
            header, key, signature = wire.signed_offer(meta, encoded, signer)
            wire.send_json(sock, {"header":header, "signature":signature})
            job.set(stage="waiting", code=digest(canonical(header))[:16].upper(), meta=meta)
            sock.settimeout(135)
            if wire.read_json(sock).get("status") != "accepted":
                raise ValueError("Receiver did not accept.")
            job.ensure_active()
            sock.settimeout(60)
            job.set(stage="sending")
            manifest = wire.transmit(sock, source, header, key, signer, job.progress)
            job.set(stage="saving")
            if wire.read_json(sock).get("received") != manifest["sha256"]:
                raise ValueError("Delivery was not confirmed. Check the receiver before retrying.")
            with self.lock:
                self.ledger.append("Sent", manifest)
            job.set(stage="done", sha256=manifest["sha256"])
