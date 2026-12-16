"""Run with python -m unittest discover -s tests -v from the project directory."""
import io
import json
import re
import tempfile
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

from app import SAMPLE, create_app
from audit import Ledger, validate
from identities import Directory
from lab import caesar, challenges, flip, mathematics
from transfer import (CIPHERS, METHODS, LIMIT, canonical, compare_hash, decrypt,
                      digest, receive, recover_key, seal)

SAMPLE_HASH = "8fe1fe94dc8f776f8c51ca650ab433a18f6de8d5f813e8808064408eba6f4725"


class CryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = Directory()
        cls.a = cls.d.register("Alice")
        cls.b = cls.d.register("Bob")
        cls.original = SAMPLE.read_bytes()

    def make(self, cipher="AES-256-GCM", method="RSA-OAEP", data=None):
        return seal(self.d, "Alice", "Bob", SAMPLE.name, self.original if data is None else data,
                    cipher, method)

    def open(self, packet):
        return receive(self.d, packet, "Alice", "Bob")

    def test_sample_and_all_four_combinations(self):
        self.assertEqual(digest(self.original), SAMPLE_HASH)
        for cipher in CIPHERS:
            for method in METHODS:
                with self.subTest(cipher=cipher, method=method):
                    p = self.make(cipher, method)
                    self.assertEqual(len(p.ciphertext), len(self.original) + 16)
                    self.assertNotIn(self.original, p.ciphertext)
                    self.assertEqual(self.open(p), (self.original, SAMPLE_HASH))

    def test_binary_empty_and_reverse_direction(self):
        for data in (b"", bytes(range(256)) * 8):
            p = seal(self.d, "Bob", "Alice", "report.bin", data,
                     "ChaCha20-Poly1305", "ECDH + HKDF")
            self.assertEqual(receive(self.d, p, "Bob", "Alice")[0], data)

    def test_oversize_and_self_transfer(self):
        with self.assertRaises(ValueError):
            self.make(data=bytes(LIMIT+1))
        with self.assertRaises(ValueError):
            seal(self.d, "Bob", "Bob", "f", b"x", "AES-256-GCM", "RSA-OAEP")

    def test_fresh_keys_nonces_and_public_material(self):
        for method in METHODS:
            p, q = self.make(method=method), self.make(method=method)
            self.assertNotEqual(p.header["nonce"], q.header["nonce"])
            self.assertNotEqual(recover_key(self.b, p.header), recover_key(self.b, q.header))
            field = "wrapped" if method == "RSA-OAEP" else "ephemeral"
            self.assertNotEqual(p.header[field], q.header[field])

    def test_wrong_rsa_private_key(self):
        with self.assertRaises(ValueError):
            recover_key(self.a, self.make().header)

    def test_wrong_ecdh_private_key(self):
        p = self.make(method="ECDH + HKDF")
        with self.assertRaises(InvalidTag):
            decrypt(p, recover_key(self.a, p.header))

    def test_wrong_key_and_tampered_ciphertext_both_ciphers(self):
        for cipher in CIPHERS:
            p = self.make(cipher)
            with self.assertRaises(InvalidTag):
                decrypt(p, flip(recover_key(self.b, p.header)))
            with self.assertRaises(InvalidTag):
                self.open(replace(p, ciphertext=flip(p.ciphertext)))

    def test_signed_metadata_and_signature(self):
        p = self.make()
        for field in ("filename", "sha256", "nonce", "wrapped"):
            modified = dict(p.header)
            modified[field] += "00"
            with self.assertRaises(InvalidSignature):
                self.open(replace(p, header=modified))
        with self.assertRaises(InvalidSignature):
            self.open(replace(p, signature=flip(p.signature)))

    def test_associated_data(self):
        p = self.make()
        with self.assertRaises(InvalidTag):
            decrypt(replace(p, header=dict(p.header, filename="different")),
                    recover_key(self.b, p.header))

    def test_hash_mismatch(self):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            compare_hash(self.original + b"!", self.make().header)

    def test_wrong_recipient_or_swapped_certificate(self):
        p = self.make()
        with self.assertRaises(ValueError):
            receive(self.d, p, "Alice", "Alice")
        with self.assertRaisesRegex(ValueError, "identity"):
            self.open(replace(p, certificate=self.b.certs["sign"]))
        with self.assertRaisesRegex(ValueError, "role"):
            self.d.check(self.b.certs["sign"], "Bob", "rsa")

    def test_expired_and_future_certificate(self):
        cert = self.a.certs["sign"]
        for when in (cert.not_valid_after_utc + timedelta(seconds=1),
                     cert.not_valid_before_utc - timedelta(seconds=1)):
            with self.assertRaisesRegex(ValueError, "validity"):
                self.d.check(cert, "Alice", "sign", when)

    def test_untrusted_authority_same_name(self):
        other = Directory()
        cert = other.register("Alice").certs["sign"]
        with self.assertRaisesRegex(ValueError, "Untrusted"):
            self.d.check(cert, "Alice", "sign")

    def test_duplicate_or_invalid_registration(self):
        for name in ("alice", "", "Alice!", "z"*21):
            with self.assertRaises(ValueError):
                self.d.register(name)

    def test_chain_corruption_rehash_and_tail_loss(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ledger.json"
            log = Ledger(path)
            p = self.make()
            for event in ("Encrypted", "Verified"):
                log.append(event, p.header)
            blocks = log.read()
            self.assertEqual(Ledger(path).read(), blocks)
            path.write_text(json.dumps(blocks[:1]))
            with self.assertRaisesRegex(ValueError, "head"):
                log.read()
            blocks[0]["sender"] = "Other"
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                validate(blocks)
            del blocks[0]["hash"]
            blocks[0]["hash"] = digest(canonical(blocks[0]))
            path.write_text(json.dumps(blocks))
            with self.assertRaisesRegex(ValueError, "broken link"):
                log.append("Verified", p.header)
            self.assertEqual(json.loads(path.read_text()), blocks)

    def test_six_challenges_preserve_real_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Ledger(Path(folder)/"audit.json")
            for method in METHODS:
                p = self.make(method=method)
                ledger.append("Encrypted", p.header)
                for event in (None, "Verified"):
                    if event:
                        ledger.append(event, p.header)
                    before = ledger.read()
                    results = challenges(self.d, p, before)
                    self.assertEqual([ok for _, ok, _ in results], [True]*6)
                    self.assertEqual(before, ledger.read())

    def test_educational_examples(self):
        self.assertEqual(caesar("XyZ, a!", 3), "AbC, d!")
        for shift in range(26):
            self.assertEqual(caesar(caesar("Abc 4", shift), -shift), "Abc 4")
        for _ in range(20):
            self.assertIn("→ 10.", mathematics()[-1][2])


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)/"web.json"
        app = create_app(cls.path)
        app.testing = True
        cls.client = app.test_client()
        page = cls.client.get("/").text
        cls.token = re.search('name="token" value="(.*?)"', page)[1]

    def post(self, url, **fields):
        return self.client.post(url, data=dict(token=self.token, **fields), follow_redirects=True)

    def test_upload_receiver_download_and_replacement(self):
        content = b"\x00\x81\xff"
        form = dict(sender="Alice", receiver="Bob", cipher="AES-256-GCM", method="RSA-OAEP")
        response = self.post("/send", file=(io.BytesIO(content), "test.bin"), **form)
        uid = re.search('/receive/([0-9a-f]+)', response.text)[1]
        self.assertEqual(self.post("/download/"+uid).status_code, 403)
        self.assertEqual(self.post("/receive/"+uid, recipient="Alice").status_code, 400)
        for _ in range(2):
            self.assertIn("Integrity match", self.post("/receive/"+uid, recipient="Bob").text)
        self.assertEqual(self.post("/download/"+uid).data, content)
        self.assertIn("2 blocks checked", self.client.get("/audit").text)
        self.assertIn("6 of 6 rejected", self.post("/checks", id=uid).text)
        self.assertIn("field-notes.txt", self.post("/send", **form).text)
        self.assertEqual(self.post("/download/"+uid).status_code, 400)

    def test_every_rendered_post_form_includes_token(self):
        for url in ("/", "/lab", "/checks"):
            for form in re.findall(r"<form[^>]*>(.*?)</form>", self.client.get(url).text, re.S):
                self.assertIn(f'name="token" value="{self.token}"', form)

    def test_request_guards(self):
        self.assertEqual(self.client.post("/send").status_code, 403)
        self.assertEqual(self.client.get("/", headers={"Host":"example.org"}).status_code, 400)
        self.assertEqual(self.client.get("/").headers["Cache-Control"], "no-store")

    def test_registration_and_lab(self):
        self.assertIn("registered with three", self.post("/register", name="Sara").text)
        self.assertIn("Def", self.post("/lab", shift="3", plain="Abc").text)
