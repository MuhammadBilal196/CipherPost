# CipherPost

Send a file directly between two computers on the same private IPv4 network. CipherPost uses a one-use invitation, receiver approval and authenticated encryption. Each computer runs its own copy. No cloud account, relay or internet connection is needed after installation.

**Windows x64** · **Up to 16 GiB per file** · **One active transfer per app**

![Receiver confirming a verified transfer](evidence/12-delivery.png)

## Run the Windows app

1. On both computers, extract the **CipherPost-Windows-x64.zip** release and open **CipherPost.exe**. The portable build includes Python and its dependencies. The GitHub **Code → Download ZIP** option contains source files instead. See the source instructions below for that version.
2. Keep the console open. The app opens the **Devices** page in your default browser. If needed, open [the local interface](http://127.0.0.1:5055/devices) on each machine. The browser address always refers to the computer you are using.
3. Use a trusted private Wi-Fi or wired network. If Windows prompts about network access, restrict it to your trusted private network. Leave the firewall enabled.
4. Press Ctrl+C in the console when finished. Closing the browser tab alone leaves the app running.

This is an unsigned academic build. Verify the archive against a checksum supplied by a trusted source. For example, in PowerShell run `Get-FileHash .\CipherPost-Windows-x64.zip -Algorithm SHA256`. If your device blocks unsigned programs, use the source instructions.

## Send your first file

| Who | Action |
| --- | --- |
| Receiver | In **Receive a file**, set a recognizable name and check the computer’s Wi-Fi or Ethernet IPv4 address. Click **Create invitation**. |
| Receiver | Click **Copy invitation**. Share the complete CP1 text privately with the intended sender. It expires after five minutes and accepts one authenticated connection. |
| Sender | In **Send a file**, enter your device name, paste the invitation and select a file. Leave AES-256-GCM and ECDH + HKDF selected for the first run. Click **Request transfer**. |
| Both | Compare all four groups of the 16-character code in person or over a trusted call. Verify the name and file size. If anything differs, decline. |
| Receiver | Click **Codes match, accept file** within two minutes. Keep both computers awake and both apps open until the transfer completes. |
| Both | Check **Transfer complete** and the matching SHA-256 values. Use **Device history** to inspect the audit log. Choose **New transfer** for the next file. |

The receiver saves verified files in **`%USERPROFILE%\CipherPost\Inbox`** on Windows or **`~/CipherPost/Inbox`** on other systems. Paste the Windows path into File Explorer. Existing files are preserved and duplicate names get a random prefix. CipherPost never opens received files automatically. Only open files you trust.

## Troubleshooting

- **Wrong address.** On Windows, run `ipconfig` and select the active Wi-Fi or Ethernet adapter’s IPv4 address. Use a private address in 10.x.x.x, 172.16–31.x.x or 192.168.x.x. The 127.0.0.1 address in test screenshots only works on a single computer.
- **Cannot connect.** Check that the receiver is still waiting, that both devices can reach each other, and that the app is allowed on the private network. Guest Wi-Fi often separates devices. Use a new invitation after any failed or cancelled attempt. Do not forward router ports.
- **Certificate failure.** Check both clocks, obtain a fresh invitation directly from the receiver and compare the new code. Never share an invitation publicly.
- **Transfer interrupted.** Check the receiver’s inbox before retrying. The final confirmation can be lost after a successful save. Resuming partial files is unsupported. Use a local disk with sufficient free space and hard-link support, such as NTFS.
- **Port already in use.** Stop the previous instance. Alternatively, set `$env:CIPHERPOST_PORT = "5056"` in PowerShell before launching. Each process needs its own data folder. Set `CIPHERPOST_HOME` to a different private folder to override the default. The Inbox and device audit log live there.
- **Large files.** Use a desktop browser, keep the original file unchanged, and avoid sleep. The app streams 1 MiB chunks. The 16 GiB limit is enforced in code. Real speed depends on the network, storage, browser and CPU.

## Run from source

Extract the repository or clone it and open a terminal in the directory containing `app.py`. Install Python 3.14. The tested Windows setup used Python 3.14.3, Flask 3.1.3 and cryptography 50.0.2.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Use **Start.bat** for subsequent launches. Package installation needs access to a Python package index.

### Linux or macOS source setup

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Windows x64 was tested. Other platforms have not been independently verified. This release has no phone client, discovery service or internet relay.

## How direct transfers work

- The local browser interface listens only on loopback. A separate TCP listener opens on the receiver’s selected interface for an invitation. It closes when the invitation is used, cancelled or expires.
- The invitation carries a private IPv4 address, temporary port, SHA-256 certificate fingerprint and random 128-bit secret. The sender pins the TLS 1.3 certificate before disclosing the secret. The TLS private key is briefly written in encrypted form for the Python SSL loader.
- The receiver supplies a new public key through that channel. ECDH uses fresh P-256 keys and HKDF-SHA-256. RSA-OAEP wraps a fresh random 32-byte file key using RSA-3072 and SHA-256.
- A temporary Ed25519 certificate signs the offer through its corresponding private key. The app checks the certificate and signature. The comparison code comes from the signed offer, including certificate fingerprints. Device labels are self-declared. Authentication relies on a private invitation and the users comparing the code independently.
- AES-256-GCM or ChaCha20-Poly1305 authenticates each chunk with an eight-byte random nonce prefix and four-byte counter. Associated data binds the offer hash and index. A final Ed25519 signature covers the header and complete SHA-256 digest.
- The receiver checks the expected byte count and tags, hashes the plaintext and verifies the signature and digest before publishing the file in the inbox. An interrupted transfer may leave a temporary partial file after a crash. Received files and local audit metadata are plaintext on disk.
- Each computer adds a local hash-linked record in `audit.json`. The in-memory head helps detect changes during a session. A complete log rewrite across a restart needs an independently trusted checkpoint to detect.

Use this project on trusted computers with people you know. Anyone controlling the local session can operate the app. There is no central account verification, revocation service, malware scanner or independent security audit. Avoid sensitive production data.

## Original course demonstrations

**Devices** sends across computers. **File demo** simulates registered users Alice and Bob inside one process for classroom inspection. Its smaller 8 MiB limit is separate. Open File demo, leave the file picker empty to use the 239-byte sample, choose the algorithms and click **Encrypt & send**, then **Verify & decrypt**. Use **Security tests** on that sample. **Audit trail** has separate device and demo views. **Learning lab** covers Caesar, toy ElGamal and modular operations.

| Assignment task | Marks | Source and evidence |
| --- | ---: | --- |
| Interface and classical cipher | 3 | templates, static, lab.py, screenshots 01 and 06 |
| Stream and block ciphers | 5 | wire.py, transfer.py, screenshots 02, 07 and 13 |
| SHA-256 integrity | 3 | transfer.py, wire.py, screenshots 03 and 12 |
| RSA, ElGamal and distribution | 5 | identities.py, wire.py, lab.py, screenshots 05 and 06 |
| ECC and HKDF | 3 | transfer.py, wire.py, screenshots 07 and 08 |
| Digital signatures and certificates | 4 | identities.py, wire.py, screenshots 03 and 11 |
| Blockchain-style record | 3 | audit.py, screenshots 04 and 14 |
| Mathematics and testing | 4 | lab.py, tests, evidence/demo.txt and evidence/tests.txt |

## Verification and building

Run the following with your virtual environment’s Python executable.

```sh
python -m unittest discover -s tests -v
python -X utf8 demo.py
```

All 31 tests passed in the release check. The classroom demo exercises four cipher and key combinations and 24 expected rejections. The network tests run real TLS sockets with separate identities and directories on one host. Browser tests with two standalone Windows processes verified the sample and a 32 MiB random file. An additional 64 MiB same-host test used the private IPv4 adapter. Tests on two separate physical machines and at the 16 GiB limit remain outstanding. See [transfer results](evidence/network.txt).

To build the executable on Windows x64 from an environment with the requirements installed, run `python -m pip install pyinstaller==6.22.3` and `python build_windows.py`. The result is `dist/CipherPost.exe`. Keep the academic report, runtime data and local builds out of the public repository. The prepared Windows release contains the portable program, quick start and third-party notices.
