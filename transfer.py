"""Hybrid file encryption. Only public delivery material crosses between roles."""
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from identities import fingerprint

CIPHERS = {"AES-256-GCM": AESGCM, "ChaCha20-Poly1305": ChaCha20Poly1305}
METHODS = {"RSA-OAEP": "rsa", "ECDH + HKDF": "ec"}
LIMIT = 8 * 1024 * 1024


def canonical(fields):
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def derive(private, peer, header):
    shared = private.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=bytes.fromhex(header["salt"]),
                info=b"CipherPost/ECDH/v1/" + canonical(header)).derive(shared)


@dataclass(frozen=True)
class Packet:
    header: dict
    ciphertext: bytes
    signature: bytes
    certificate: x509.Certificate


def seal(directory, sender, receiver, filename, data, cipher, method):
    if sender == receiver or sender not in directory.members or receiver not in directory.members:
        raise ValueError("Select two different registered users.")
    if cipher not in CIPHERS or method not in METHODS:
        raise ValueError("Unknown transfer settings.")
    if len(data) > LIMIT or not filename or len(filename) > 180:
        raise ValueError("Choose a file up to 8 MiB with a name of 1–180 characters.")
    author = directory.members[sender]
    role = METHODS[method]
    recipient_cert = directory.members[receiver].certs[role]
    recipient_key = directory.check(recipient_cert, receiver, role)
    signing_cert = author.certs["sign"]
    directory.check(signing_cert, sender, "sign")
    nonce = secrets.token_bytes(12)
    header = dict(version=1, id=secrets.token_hex(16), sender=sender, receiver=receiver,
                  filename=filename, size=len(data), sha256=digest(data), cipher=cipher,
                  method=method, nonce=nonce.hex(), recipient=fingerprint(recipient_cert),
                  signer=fingerprint(signing_cert))
    if role == "rsa":
        key = secrets.token_bytes(32)
        header["wrapped"] = recipient_key.encrypt(key, oaep()).hex()
    else:
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        header["ephemeral"] = ephemeral.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()
        header["salt"] = secrets.token_hex(32)
        key = derive(ephemeral, recipient_key, header)
    # Authenticate the routing fields with AEAD and sign the file digest and context.
    context = canonical(header)
    ciphertext = CIPHERS[cipher](key).encrypt(nonce, data, context)
    signature = author.keys["sign"].sign(context)
    return Packet(header, ciphertext, signature, signing_cert)


def recover_key(member, header):
    if METHODS[header["method"]] == "rsa":
        return member.keys["rsa"].decrypt(bytes.fromhex(header["wrapped"]), oaep())
    point = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(header["ephemeral"]))
    return derive(member.keys["ec"], point, header)


def decrypt(packet, key):
    header = packet.header
    return CIPHERS[header["cipher"]](key).decrypt(
        bytes.fromhex(header["nonce"]), packet.ciphertext, canonical(header))


def compare_hash(data, header):
    actual = digest(data)
    if not hmac.compare_digest(header["sha256"], actual) or len(data) != header["size"]:
        raise ValueError("Integrity mismatch. File withheld.")
    return actual


def receive(directory, packet, expected_sender, receiver):
    header = packet.header
    if header["receiver"] != receiver or header["sender"] != expected_sender:
        raise ValueError("Unexpected sender or receiver.")
    public = directory.check(packet.certificate, expected_sender, "sign")
    public.verify(packet.signature, canonical(header))
    member = directory.members[receiver]
    role = METHODS[header["method"]]
    cert = member.certs[role]
    directory.check(cert, receiver, role)
    if fingerprint(cert) != header["recipient"] or fingerprint(packet.certificate) != header["signer"]:
        raise ValueError("Certificate fingerprint mismatch.")
    data = decrypt(packet, recover_key(member, header))
    return data, compare_hash(data, header)
