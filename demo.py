"""Repeatable terminal demonstration using only the supplied sample and a temporary ledger."""
import platform
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from identities import Directory
from transfer import CIPHERS, METHODS, seal, receive, digest
from audit import Ledger
from lab import challenges, mathematics, caesar


def main():
    print("CipherPost    |    End-to-end lab demonstration")
    print("Python", platform.python_version(), "   cryptography", version("cryptography"),
          "   Flask", version("Flask"))
    path = Path(__file__).resolve().parent / "samples" / "field-notes.txt"
    data = path.read_bytes()
    directory = Directory()
    for name in ("Alice", "Bob"):
        directory.register(name)
    print("Registered Alice and Bob with Ed25519, RSA-3072 and P-256 certificates.")
    print("Sample", path.name, len(data), "bytes")
    print("Original SHA-256", digest(data))
    with TemporaryDirectory() as folder:
        log = Ledger(Path(folder) / "demo.json")
        for cipher in CIPHERS:
            for method in METHODS:
                p = seal(directory, "Alice", "Bob", path.name, data, cipher, method)
                log.append("Encrypted", p.header)
                print("\nAlice -> Bob   ", cipher, "  /  ", method)
                print("Recipient certificate valid. Nonce", p.header["nonce"])
                print("Ciphertext with tag", len(p.ciphertext), "bytes")
                print("Key material", "RSA-wrapped key" if "wrapped" in p.header
                      else "ephemeral P-256 point and HKDF salt")
                output, actual = receive(directory, p, "Alice", "Bob")
                if data != output:
                    raise RuntimeError("Byte comparison failed")
                log.append("Verified", p.header)
                print("Sender certificate valid. Ed25519 signature verified.")
                print("Received SHA-256", actual)
                print("MATCH   Authenticated decryption and byte comparison passed.")
                print("VALID  ", len(log.read()), "blocks. Head", log.head)
                for label, ok, reason in challenges(directory, p, log.read()):
                    if not ok:
                        raise RuntimeError(label + " was accepted")
                    print("  BLOCKED   ", label.ljust(25), reason)
        print("\nAfter tests:", len(log.read()), "unaltered blocks verified.")
    plain = "Meet at Gate B, 9 AM."
    encrypted = caesar(plain, 3)
    print("\nCaesar shift 3    ", plain, "->", encrypted, "->", caesar(encrypted, -3))
    for title, calculation, explanation in mathematics():
        print(title, "  ", calculation, "\n   ", explanation)
    print("\nPASS   4 file round trips and 24 expected rejections.")


if __name__ == "__main__":
    main()
