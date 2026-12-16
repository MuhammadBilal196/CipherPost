"""Classroom examples and negative controls, isolated from live transfers."""
import math
import secrets
from dataclasses import replace
from cryptography.exceptions import InvalidTag, InvalidSignature
from audit import validate
from transfer import METHODS, compare_hash, decrypt, receive, digest, canonical


def caesar(text, shift):
    def rotate(letter):
        if "A" <= letter <= "Z":
            base = 65
        elif "a" <= letter <= "z":
            base = 97
        else:
            return letter
        return chr(base + (ord(letter) - base + shift) % 26)
    return "".join(rotate(letter) for letter in text)


def mathematics():
    # Small public examples only. These values never enter the transfer module.
    p, g, message = 23, 5, 10
    x, k = secrets.randbelow(21) + 1, secrets.randbelow(21) + 1
    y = pow(g, x, p)
    a = pow(g, k, p)
    b = message * pow(y, k, p) % p
    factor = pow(a, x, p)
    recovered = b * pow(factor, -1, p) % p
    return [
        ("Greatest common divisor", f"gcd(17, 3120) = {math.gcd(17, 3120)}",
         "Coprime numbers make an inverse possible. RSA uses this condition when choosing exponents."),
        ("Modular inverse", f"17 × {pow(17, -1, 3120)} mod 3120 = 1",
         "Multiplying by the inverse undoes multiplication by 17 modulo 3120."),
        ("Modular power", f"5⁶ mod 23 = {pow(5, 6, 23)}",
         "Repeated squaring computes powers with small intermediate residues."),
        ("Prime field", f"7 × 9 mod 23 = {7*9%23}",
         "In F₂₃ every nonzero element has an inverse. P-256 uses a much larger prime field for curve coordinates."),
        ("Toy ElGamal", f"p = 23, g = 5, x = {x}, y = {y}, k = {k}",
         f"m = {message} → ({a}, {b}) → {recovered}. Compute a = gᵏ and b = m·yᵏ. Recover m by dividing b by aˣ modulo p.")
    ]


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def challenges(directory, packet, blocks):
    h = packet.header
    sender, receiver = h["sender"], h["receiver"]
    original, _ = receive(directory, packet, sender, receiver)
    role = METHODS[h["method"]]
    # Change only a copy. Recompute block 1 to isolate the next link check.
    copy = [dict(block) for block in blocks]
    copy[0]["filename"] += ".edited"
    if len(copy) > 1:
        del copy[0]["hash"]
        copy[0]["hash"] = digest(canonical(copy[0]))
    checks = [
        ("Wrong file key", InvalidTag, lambda: decrypt(packet, secrets.token_bytes(32))),
        ("Edited ciphertext", InvalidTag,
         lambda: receive(directory, replace(packet, ciphertext=flip(packet.ciphertext)), sender, receiver)),
        ("Invalid signature", InvalidSignature,
         lambda: receive(directory, replace(packet, signature=flip(packet.signature)), sender, receiver)),
        ("Substituted certificate", ValueError,
         lambda: directory.check(directory.members[sender].certs[role], receiver, role)),
        ("Altered plaintext", ValueError, lambda: compare_hash(original + b"!", h)),
        ("Edited first block", ValueError, lambda: validate(copy)),
    ]
    results = []
    for label, expected, operation in checks:
        try:
            operation()
        except expected as error:
            results.append((label, True, str(error) or expected.__name__))
        else:
            results.append((label, False, "Unexpected acceptance"))
    return results
