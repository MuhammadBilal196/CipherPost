"""Local browser interface for direct transfers and the classroom lab."""
import io
import sys
import logging
from urllib.parse import unquote
from devices import Device
import wire
import os
from pathlib import Path
import secrets
import threading
import webbrowser
from flask import Flask, g, abort, render_template, request, send_file, redirect, url_for
from cryptography.exceptions import InvalidSignature, InvalidTag

from identities import Directory, fingerprint
from transfer import CIPHERS, METHODS, LIMIT, seal, receive
from audit import Ledger
from lab import caesar, challenges, mathematics

BASE = Path(__file__).resolve().parent
SAMPLE = BASE / "samples" / "field-notes.txt"


def create_app(ledger_path=None):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=LIMIT + 65536,
                      TRUSTED_HOSTS=["127.0.0.1", "localhost"])
    folder = (Path(ledger_path).parent / "devices" if ledger_path else
              Path(os.getenv("CIPHERPOST_HOME", Path.home() / "CipherPost")))
    device = Device(folder)
    demo_lock = threading.RLock()
    directory = Directory()
    for name in ("Alice", "Bob"):
        directory.register(name)
    ledger = Ledger(ledger_path or (folder / "lab-audit.json" if getattr(sys, "frozen", False) else BASE / "runtime" / "audit.json"))
    token = secrets.token_hex(32)
    # Classroom state stays separate from actual transfers.
    current = {}

    @app.before_request
    def guard():
        if request.headers.get("Sec-Fetch-Site") == "cross-site" and request.method != "GET":
            abort(403)
        if request.path.startswith("/devices/api/"):
            if request.headers.get("X-CipherPost") != token:
                abort(403)
            if request.endpoint == "upload":
                request.max_content_length = wire.MAX_SIZE
            return
        if request.method == "POST" and request.form.get("token") != token:
            abort(403)
        if request.endpoint not in ("static", "devices"):
            demo_lock.acquire()
            g.lab_locked = True

    @app.teardown_request
    def unlock(error):
        if g.pop("lab_locked", False):
            demo_lock.release()

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        return response

    def page(view="transfer", **extra):
        packet = current.get("packet")
        return render_template("index.html", view=view, packet=packet,
            h=packet.header if packet else {}, actual=current.get("actual"),
            names=directory.members, root=fingerprint(directory.root), token=token,
            methods=METHODS, ciphers=CIPHERS, **extra)

    @app.errorhandler(413)
    def too_large(error):
        if request.endpoint == "upload":
            return {"error":"Choose a file up to 16 GiB."}, 413
        return page(error="File too large. Choose a file up to 8 MiB."), 413

    @app.errorhandler(InvalidTag)
    @app.errorhandler(InvalidSignature)
    @app.errorhandler(ValueError)
    @app.errorhandler(OSError)
    def failure(error):
        message = str(error) or type(error).__name__
        if isinstance(error, OSError):
            message = "Storage unavailable. Check the runtime folder permissions."
        if request.path.startswith("/devices/api/"):
            return {"error":message}, 400
        return page(error=message), 400

    @app.get("/devices")
    def devices():
        return page("devices", addresses=wire.interfaces())

    @app.get("/devices/api/status")
    def status():
        return device.status()

    @app.post("/devices/api/listen")
    def listen():
        data = request.get_json()
        device.listen(data["ip"], data["name"])
        return device.status()

    @app.post("/devices/api/action")
    def action():
        data = request.get_json()
        device.action(data["job"], data["action"])
        return device.status()

    @app.post("/devices/api/send")
    def upload():
        if request.mimetype != "application/octet-stream":
            abort(415)
        def value(key):
            return unquote(request.headers["X-CP-" + key], errors="strict")
        return device.send(request.stream, request.content_length, value("File"),
                           value("Name"), value("Invite"), value("Cipher"), value("Method"))

    @app.get("/")
    def home():
        return page()

    @app.post("/register")
    def register():
        member = directory.register(request.form["name"])
        return page(notice=f"{member.name} registered with three certified keys.")

    @app.post("/send")
    def send():
        form = request.form
        upload = request.files.get("file")
        if upload and upload.filename:
            name = upload.filename.replace(chr(92), "/").split("/")[-1]
            if name in (".", "..") or any(ord(c) < 32 or c == ":" for c in name):
                raise ValueError("Invalid file name.")
            data = upload.read(LIMIT + 1)
        else:
            name, data = SAMPLE.name, SAMPLE.read_bytes()
        packet = seal(directory, form["sender"], form["receiver"], name,
                      data, form["cipher"], form["method"])
        ledger.append("Encrypted", packet.header)
        current.clear()
        current.update(packet=packet, sender=form["sender"], receiver=form["receiver"])
        return redirect(url_for("home"), code=303)

    def latest(identifier):
        packet = current.get("packet")
        if not packet or packet.header["id"] != identifier:
            raise ValueError("This transfer has been replaced. Open the latest transfer.")
        return packet

    @app.post("/receive/<identifier>")
    def open_packet(identifier):
        packet = latest(identifier)
        data, actual = receive(directory, packet, current["sender"], request.form["recipient"])
        if "actual" not in current:
            ledger.append("Verified", packet.header)
        current["actual"] = actual
        return redirect(url_for("home"), code=303)

    @app.post("/download/<identifier>")
    def download(identifier):
        packet = latest(identifier)
        if "actual" not in current:
            abort(403)
        data, _ = receive(directory, packet, current["sender"], current["receiver"])
        return send_file(io.BytesIO(data), as_attachment=True,
                         download_name=packet.header["filename"], mimetype="application/octet-stream")

    @app.get("/audit")
    def audit():
        if request.args.get("mode") == "devices":
            with device.lock:
                return page("audit", records=device.ledger.read(), direct=True)
        return page("audit", records=ledger.read(), direct=False)

    @app.route("/checks", methods=["GET", "POST"])
    def checks():
        results = None
        if request.method == "POST":
            packet = latest(request.form["id"])
            results = challenges(directory, packet, ledger.read())
        return page("checks", results=results)

    @app.route("/lab", methods=["GET", "POST"])
    def lab():
        plain = request.form.get("plain", "Meet at Gate B, 9 AM.")[:120]
        shift = int(request.form.get("shift", 3)) % 26
        encrypted = caesar(plain, shift)
        return page("lab", plain=plain, shift=shift, encrypted=encrypted,
                    recovered=caesar(encrypted, -shift), examples=mathematics())

    return app


if __name__ == "__main__":
    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    port = int(os.environ.get("CIPHERPOST_PORT", "5055"))
    server = make_server("127.0.0.1", port, create_app(), threaded=True)
    address = f"http://127.0.0.1:{server.server_port}/devices"
    print(f"Open {address}   |   Ctrl+C to stop", flush=True)
    if not os.environ.get("CIPHERPOST_NO_BROWSER"):
        threading.Timer(0.5, webbrowser.open, args=(address,)).start()
    server.serve_forever()
