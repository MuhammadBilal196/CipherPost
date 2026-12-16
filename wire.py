"""CipherPost v1. Pin the TLS peer before disclosing the invitation secret.
Only the receiver opens a network listener. The browser UI stays on loopback.
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import tempfile
import unicodedata

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from identities import subject, fingerprint
from transfer import CIPHERS, METHODS, canonical, derive, digest, oaep

CHUNK = 1024 * 1024
MAX_SIZE = 16 * 1024**3
MAX_CONTROL = 16384
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
VERSION = "CP1"


def private_ip(value):
    ip = ipaddress.IPv4Address(value)
    if not any(ip in net for net in PRIVATE) and ip != ipaddress.IPv4Address("127.0.0.1"):
        raise ValueError("Use a private IPv4 address on your local network.")
    return str(ip)


def interfaces():
    found = []
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if any(ipaddress.ip_address(ip) in net for net in PRIVATE):
                found.append(ip)
    except OSError:
        pass
    return list(dict.fromkeys(found)) or ["127.0.0.1"]


def invitation(ip, port, pin, secret):
    value = base64.urlsafe_b64encode(bytes.fromhex(pin) + secret).decode()
    return f"{VERSION}.{ip}:{port}.{value}"


def parse_invite(text):
    match = re.fullmatch(r"CP1\.([0-9.]{7,15}):([0-9]{1,5})\.([A-Za-z0-9_-]{64})", text.strip())
    if not match or not 1024 <= int(match[2]) <= 65535:
        raise ValueError("Paste the complete invitation from the receiver.")
    raw = base64.urlsafe_b64decode(match[3])
    return private_ip(match[1]), int(match[2]), raw[:32].hex(), raw[32:]


def check_name(name):
    if not isinstance(name, str) or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9 _-]{0,31}", name):
        raise ValueError("Use a device label of 1–32 letters, digits, spaces, _ or -.")
    return name


def check_file(name, size):
    if type(size) is not int or not 0 <= size <= MAX_SIZE:
        raise ValueError("Choose a file up to 16 GiB.")
    if (not isinstance(name, str) or not name or len(name.encode()) > 180
            or name != name.strip() or name.startswith(".") or name.endswith(".")
            or any(c in '<>:"/\\|?*' or unicodedata.category(c).startswith("C") for c in name)
            or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])",
                            name.split(".")[0].strip())):
        raise ValueError("Rename the file using a short, portable file name.")


def certificate(key, label):
    now = datetime.now(timezone.utc)
    dn = subject(label)
    return (x509.CertificateBuilder().subject_name(dn).issuer_name(dn)
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(minutes=20))
            .add_extension(x509.BasicConstraints(False, None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False,
                                         False, False, False, False), True)
            .sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()))


def validate_cert(cert, name, kind):
    public = cert.public_key()
    now = datetime.now(timezone.utc)
    if (not isinstance(public, kind) or cert.subject != subject(check_name(name))
            or not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
            or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature):
        raise ValueError("Certificate rejected. Check both device clocks.")
    cert.verify_directly_issued_by(cert)
    return public


def server_context(name):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = certificate(key, name)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    # The stdlib needs a filename. Encrypt the PEM even inside the temporary directory.
    password = secrets.token_bytes(32).hex().encode()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "session.pem"
        path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                          ser.BestAvailableEncryption(password))
                         + cert.public_bytes(ser.Encoding.PEM))
        ctx.load_cert_chain(str(path), password=password)
    return ctx, fingerprint(cert)


def connect(invite):
    ip, port, pin, secret = parse_invite(invite)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Trust exactly the DER fingerprint from the private invitation, without public Web PKI.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, port), timeout=10)
    tls = ctx.wrap_socket(raw)
    try:
        cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
        if not hmac.compare_digest(fingerprint(cert), pin):
            raise ValueError("Receiver certificate does not match the invitation.")
        receiver = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        validate_cert(cert, receiver, ec.EllipticCurvePublicKey)
        tls.sendall(secret)
        return tls, receiver, pin
    except Exception:
        tls.close()
        raise


def read_exact(stream, size):
    data = bytearray(size)
    view = memoryview(data)
    while view:
        n = stream.recv_into(view)
        if not n:
            raise ConnectionError("Incomplete transfer.")
        view = view[n:]
    return bytes(data)


def send_json(stream, obj):
    data = canonical(obj)
    if len(data) > MAX_CONTROL:
        raise ValueError("Control message too large.")
    stream.sendall(len(data).to_bytes(4, "big") + data)


def read_json(stream):
    count = int.from_bytes(read_exact(stream, 4), "big")
    if not 1 <= count <= MAX_CONTROL:
        raise ValueError("Invalid message length.")
    data = json.loads(read_exact(stream, count))
    if not isinstance(data, dict):
        raise ValueError("Invalid message.")
    return data


def receiver_material(method):
    if method == "RSA-OAEP":
        key = rsa.generate_private_key(65537, 3072)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    return key, key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo).hex()


def file_key(header, encoded):
    peer = ser.load_der_public_key(bytes.fromhex(encoded))
    if header["method"] == "RSA-OAEP":
        if not isinstance(peer, rsa.RSAPublicKey) or peer.key_size != 3072:
            raise ValueError("Invalid RSA public key.")
        key = secrets.token_bytes(32)
        header["wrapped"] = peer.encrypt(key, oaep()).hex()
        return key
    if not isinstance(peer, ec.EllipticCurvePublicKey) or not isinstance(peer.curve, ec.SECP256R1):
        raise ValueError("Invalid elliptic curve.")
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    header.update(salt=secrets.token_hex(32), ephemeral=ephemeral.public_key().public_bytes(
        ser.Encoding.X962, ser.PublicFormat.CompressedPoint).hex())
    return derive(ephemeral, peer, header)


def unwrap(header, private):
    if header["method"] == "RSA-OAEP":
        key = private.decrypt(bytes.fromhex(header["wrapped"]), oaep())
        if len(key) != 32:
            raise ValueError("Invalid key size.")
        return key
    point = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(header["ephemeral"]))
    return derive(private, point, header)


def signed_offer(meta, key, signer):
    header = dict(meta, prefix=secrets.token_hex(8))
    secret = file_key(header, key)
    return header, secret, signer.sign(b"CP1 offer/" + canonical(header)).hex()


def verify_offer(meta, header, signature, public):
    if any(header.get(k) != v for k, v in meta.items()) or len(bytes.fromhex(header["prefix"])) != 8:
        raise ValueError("The signed offer differs from the requested file.")
    public.verify(bytes.fromhex(signature), b"CP1 offer/" + canonical(header))


def chunks(header):
    # Exactly one authenticated record even for an empty file. The counter cannot wrap.
    context = hashlib.sha256(canonical(header)).digest()
    prefix = bytes.fromhex(header["prefix"])
    for start in range(0, max(1, header["size"]), CHUNK):
        index = (start // CHUNK).to_bytes(4, "big")
        yield min(CHUNK, header["size"]-start), prefix+index, context+index


def transmit(sock, source, header, key, signer, progress):
    cipher = CIPHERS[header["cipher"]](key)
    hashed = hashlib.sha256()
    for count, nonce, aad in chunks(header):
        block = source.read(count)
        if len(block) != count:
            raise ValueError("File ended early.")
        hashed.update(block)
        sock.sendall(cipher.encrypt(nonce, block, aad))
        progress(count)
    manifest = dict(header, sha256=hashed.hexdigest())
    signature = signer.sign(b"CP1 final/" + canonical(manifest))
    send_json(sock, {"sha256": manifest["sha256"], "signature": signature.hex()})
    return manifest


def collect(sock, output, header, key, public, progress):
    cipher = CIPHERS[header["cipher"]](key)
    hashed = hashlib.sha256()
    for count, nonce, aad in chunks(header):
        block = cipher.decrypt(nonce, read_exact(sock, count+16), aad)
        output.write(block)
        hashed.update(block)
        progress(count)
    final = read_json(sock)
    manifest = dict(header, sha256=final["sha256"])
    public.verify(bytes.fromhex(final["signature"]), b"CP1 final/" + canonical(manifest))
    if not hmac.compare_digest(hashed.hexdigest(), manifest["sha256"]):
        raise ValueError("File hash mismatch.")
    return manifest
