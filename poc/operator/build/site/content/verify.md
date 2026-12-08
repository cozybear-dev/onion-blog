---
title: "Verify Signatures"
---

This page explains how to verify published posts, rendered HTML, and address statements with OpenPGP using pinned keyrings (`gpgv`).

1. Save the identity public key from `/keys/identity.asc`, confirm its full 40-hex fingerprint against an independent channel, and dearmor it into a pinned keyring:

       gpg --dearmor -o identity.gpg identity.asc

2. Save the content-signing public key from `/keys/content.asc`, verify it is certified by your pinned identity key, and dearmor it into `content.gpg`:

       gpg --dearmor -o content.gpg content.asc

3. Verify the signed address statement at `/address.txt.asc` against your pinned identity keyring:

       gpgv --keyring ./identity.gpg --output address.txt address.txt.asc

   Always inspect `serial:`, `issued:`, `valid-until:`, `current:`, and `backup:` in `address.txt`:
   - Reject statements whose `valid-until:` date has passed or whose `serial:` is older than the last one you saw (protects against replay on a hijacked old address).
   - If the current address disappears or looks suspicious, check the pre-announced `backup:` address directly.

4. Verify the signed site manifest (`/MANIFEST.txt.asc`) to check rendered HTML and all static files:

       gpgv --keyring ./content.gpg --output MANIFEST.txt MANIFEST.txt.asc
       sha256sum -c MANIFEST.txt

5. For any individual post, download `source.md` and `source.md.asc` and verify against `content.gpg`:

       gpgv --keyring ./content.gpg source.md.asc source.md
