"""Exercise real TLS sockets, independent keys and separate home directories."""
import io
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519

from devices import Device
from transfer import CIPHERS, METHODS, digest
import wire


def wait(job, stage):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        status = job.snapshot()
        if status["stage"] == stage:
            return status
        if status["stage"] == "error":
            raise AssertionError(status["error"])
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for " + stage)


class NetworkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.a = Device(Path(temp.name) / "A")
        self.b = Device(Path(temp.name) / "B")

    def listen(self):
        self.job = self.b.listen("127.0.0.1", "Notebook")
        return wait(self.job, "listening")["invite"]

    def tearDown(self):
        for device in (self.b, self.a):
            job = device.job
            if job and not job.done.is_set():
                try:
                    job.decide("cancel")
                except ValueError:
                    pass
                job.done.wait(5)

    def transfer(self, data, cipher="AES-256-GCM", method="ECDH + HKDF", action="accept"):
        invite = self.last_invite = self.listen()
        sender = threading.Thread(target=self.a.send, args=(
            io.BytesIO(data), len(data), "trial.bin", "Laptop", invite, cipher, method))
        sender.start()
        info = wait(self.job, "confirm")
        self.assertEqual(info["code"], wait(self.a.job, "waiting")["code"])
        self.assertEqual(info["count"], 0)
        self.b.action(info["job"], action)
        sender.join(15)
        self.assertFalse(sender.is_alive())
        self.assertTrue(self.job.done.wait(5))
        return self.a.status(), self.b.status()

    def test_all_methods_and_no_overwrite(self):
        for cipher in CIPHERS:
            for method in METHODS:
                data = secrets.token_bytes(wire.CHUNK + 257)
                sent, got = self.transfer(data, cipher, method)
                self.assertEqual(sent["stage"], "done", sent.get("error"))
                self.assertEqual(got["sha256"], digest(data))
                self.assertEqual((self.b.folder / "Inbox" / got["saved"]).read_bytes(), data)
        self.assertEqual(len(list((self.b.folder/"Inbox").iterdir())), 4)
        self.assertEqual(len(self.a.ledger.read()), 4)
        self.assertEqual(len(self.b.ledger.read()), 4)

    def test_empty_and_exact_chunk(self):
        for data in (b"", bytes(wire.CHUNK)):
            sent, got = self.transfer(data)
            self.assertEqual(sent["sha256"], got["sha256"])
            self.assertEqual(got["count"], len(data))

    def test_decline_no_output(self):
        sent, got = self.transfer(b"x", action="cancel")
        self.assertEqual((sent["stage"], got["stage"]), ("error","error"))
        self.assertFalse((self.b.folder/"Inbox").exists())
        self.assertEqual(self.b.ledger.read(), [])

    def test_invalid_final_signature_no_output(self):
        original = wire.send_json
        def altered(sock, packet):
            if "sha256" in packet:
                packet = dict(packet, signature="00"*64)
            original(sock, packet)
        with patch.object(wire, "send_json", altered):
            sent, got = self.transfer(b"sample")
        self.assertEqual((sent["stage"], got["stage"]), ("error","error"))
        self.assertEqual(list((self.b.folder/"Inbox").iterdir()), [])
        self.assertEqual(self.b.ledger.read(), [])

    def test_wrong_pin_wrong_secret_and_cancel(self):
        ip, port, pin, secret = wire.parse_invite(self.listen())
        with self.assertRaisesRegex(ValueError, "certificate"):
            wire.connect(wire.invitation(ip, port, "00"*32, secret))
        with wire.connect(wire.invitation(ip, port, pin, bytes(16)))[0] as sock:
            self.assertEqual(sock.recv(1), b"")
        self.assertEqual(self.b.status()["stage"], "listening")
        with self.assertRaises(ValueError):
            self.b.action("stale","accept")
        with self.assertRaises(ValueError):
            self.b.listen("127.0.0.1","Busy")
        self.job.decide("cancel")
        self.assertTrue(self.job.done.wait(2))
        with self.assertRaises(OSError):
            socket.create_connection((ip,port),timeout=1)

    def test_spent_invitation(self):
        self.transfer(b"one-use")
        ip, port, *_ = wire.parse_invite(self.last_invite)
        with self.assertRaises(OSError):
            socket.create_connection((ip, port),timeout=1)

    def test_unsafe_paths_sizes_and_addresses(self):
        for filename in ("../../x",r"..\x", "C:bad", "a/b", "NUL.txt", "COM1",
                         ".env", "test\u202etxt", "trailing.", "file:stream"):
            with self.assertRaises(ValueError):
                wire.check_file(filename, 1)
        for n in (-1, True, wire.MAX_SIZE+1):
            with self.assertRaises(ValueError):
                wire.check_file("x",n)
        for ip in ("8.8.8.8", "localhost", "0.0.0.0", "169.254.169.254"):
            with self.assertRaises(ValueError):
                wire.private_ip(ip)


class StreamTests(unittest.TestCase):
    class MemoryWire(io.BytesIO):
        recv_into = io.BytesIO.readinto
        def sendall(self, data):
            self.write(data)

    def test_tampering_and_truncation(self):
        for cipher in CIPHERS:
            header = dict(cipher=cipher, prefix=secrets.token_hex(8), size=3)
            key = secrets.token_bytes(32)
            signer = ed25519.Ed25519PrivateKey.generate()
            pipe = self.MemoryWire()
            wire.transmit(pipe, io.BytesIO(b"abc"), header, key, signer, lambda _:None)
            raw = pipe.getvalue()
            for changed, error in ((bytes([raw[0]^1])+raw[1:],InvalidTag),(raw[:-1],ConnectionError)):
                with self.assertRaises(error):
                    wire.collect(self.MemoryWire(changed), io.BytesIO(), header, key,
                                 signer.public_key(), lambda _:None)

    def test_signed_offer_binds_name(self):
        private, public = wire.receiver_material("ECDH + HKDF")
        signer = ed25519.Ed25519PrivateKey.generate()
        meta = dict(filename="a.bin", method="ECDH + HKDF")
        header, key, signature = wire.signed_offer(meta, public, signer)
        self.assertEqual(key, wire.unwrap(header, private))
        with self.assertRaises(InvalidSignature):
            wire.verify_offer(dict(meta,filename="b.bin"), dict(header,filename="b.bin"),
                              signature, signer.public_key())

    def test_counter_does_not_repeat(self):
        pairs = list(wire.chunks(dict(prefix=secrets.token_hex(8),size=3*wire.CHUNK+1)))
        self.assertEqual(len({item[1] for item in pairs}),4)
        self.assertEqual([item[0] for item in pairs], [wire.CHUNK]*3+[1])
