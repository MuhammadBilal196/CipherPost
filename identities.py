"""A one-level test PKI. Keys exist only in this process."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID


def subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def usage(role):
    return x509.KeyUsage(
        digital_signature=role == "sign", content_commitment=False,
        key_encipherment=role == "rsa", data_encipherment=False,
        key_agreement=role == "ec", key_cert_sign=role == "ca",
        crl_sign=False, encipher_only=False, decipher_only=False)


@dataclass
class Member:
    name: str
    keys: dict
    certs: dict


class Directory:
    def __init__(self):
        self._issuer = ed25519.Ed25519PrivateKey.generate()
        self.authority = subject("CipherPost Lab CA")
        self.root = self._issue(self.authority, self._issuer.public_key(), "ca")
        self.members = {}
        self._pins = {}

    def _issue(self, owner, public_key, role):
        now = datetime.now(timezone.utc)
        ca = role == "ca"
        return (x509.CertificateBuilder().subject_name(owner)
                .issuer_name(self.authority).public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=365 if ca else 30))
                .add_extension(x509.BasicConstraints(ca, 0 if ca else None), True)
                .add_extension(usage(role), True).sign(self._issuer, None))

    def register(self, name):
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,19}", name):
            raise ValueError("Start with a letter. Use 1–20 letters, digits, _ or -.")
        if name.lower() in {key.lower() for key in self.members}:
            raise ValueError("That name is registered already.")
        keys = {"sign": ed25519.Ed25519PrivateKey.generate(),
                "rsa": rsa.generate_private_key(65537, 3072),
                "ec": ec.generate_private_key(ec.SECP256R1())}
        certs = {role: self._issue(subject(name), key.public_key(), role)
                 for role, key in keys.items()}
        for role, cert in certs.items():
            self._pins[name, role] = fingerprint(cert)
        self.members[name] = Member(name, keys, certs)
        return self.members[name]

    def check(self, cert, name, role, now=None):
        """Check a directly issued leaf against the locally trusted root and enrollment."""
        now = now or datetime.now(timezone.utc)
        for item in (self.root, cert):
            if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
                raise ValueError("Certificate outside its validity period.")
        try:
            cert.verify_directly_issued_by(self.root)
        except (InvalidSignature, ValueError) as error:
            raise ValueError("Untrusted certificate issuer or signature.") from error
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        purpose = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if cert.subject != subject(name):
            raise ValueError("Certificate identity mismatch.")
        if constraints.ca or purpose != usage(role):
            raise ValueError("Certificate has the wrong role.")
        if self._pins.get((name, role)) != fingerprint(cert):
            raise ValueError("Certificate differs from enrollment.")
        return cert.public_key()
