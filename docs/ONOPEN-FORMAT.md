# The `.onopen` file format, version 1

`onopen save` writes a scan as a `.onopen` file; `onopen show` and the web viewer read it.
This document is enough to write a reader from scratch, for example in a browser with
WebCrypto (HKDF-SHA256) and `@noble/ciphers` (`xchacha20poly1305`, `chacha20`).
The reference implementation is `src/seal.rs` (envelope) and `src/onopen_file.rs` (document).
`tests/fixtures/onopen-vector/` is a test vector: `report.onopen`, its key `key.txt` and
the expected plaintext `plaintext.txt`.

## What protects it, honestly

- The content is encrypted and authenticated with **XChaCha20-Poly1305** under a **256-bit key
  used for that file only**. The strength is 256 bits. Nothing here is home-made cryptography.
- The NULVEC symbols the file is written in are the brand's look. They keep a casual glance
  from reading anything, but they are obfuscation, not protection: the protection is the
  encryption under them.
- Changing any character of the stamp, notice, header or body makes the file refuse to open
  (**ALTERED**). Nothing is ever shown half-read.
- Someone holding a copy can try keys on their own machine forever; what stops them is that
  there are 2^256 keys, not any lock in the viewer.
- If the machine secret is lost (the computer is wiped), nobody can open files sealed under
  it, including its owner.

## Layout

The file is UTF-8 text, lines separated by `\n`:

```
line 1   ONOPEN-REPORT/1
line 2   Encrypted onopen report. It cannot be read or changed without its key. Open it with `onopen show` on the computer that wrote it, or in the onopen web viewer with the key from `onopen key`.
line 3   header: 114 symbols
line 4+  body: symbols, 64 per line, last line may be shorter; the file ends with "\n"
```

Before reading, a reader removes a leading U+FEFF and replaces every `\r\n` with `\n`.
A file whose first line is not exactly `ONOPEN-REPORT/1` is not an onopen report.

## The alphabet

`ALPHABET` is the 112 symbols of NULVEC vocabulary v2, in the order of its map:

```
index  0-15   ∅ ⌇ ⋊ ⊳ ⌥ ⋈ ⊶ ⌤ ⋉ ⊹ ⌬ ⊿ ⋌ ⊸ ∊ ⌽
```

The full list, as code points, is `ALPHABET` in `src/seal.rs` (U+2205, U+2307, U+22CA, …,
U+2346). No symbol repeats and none is whitespace. The first sixteen are the vocabulary's
symbols for the hex digits `0`–`f`.

## Header (line 3)

57 bytes written as 114 hex digits (high nibble first), each digit `d` written as
`ALPHABET[d]`. Any other symbol, or another length, means the file was altered.

| bytes | field |
|---|---|
| 0 | version, `0x01` (another value: written by a newer onopen) |
| 1–16 | file id, random |
| 17–40 | XChaCha20 nonce, random |
| 41–56 | key check |

## Keys

All derivations are HKDF-SHA256 (RFC 5869) with 32 bytes of output unless stated.

- **Machine secret** `M`: 2000 random decimal digits, kept only on the computer that writes
  the files (`%APPDATA%\onopen\key` protected with Windows DPAPI; elsewhere
  `~/.config/onopen/key`, mode 600). It is never shown or pasted.
- **File key** `K = HKDF(salt = file id, ikm = M as ASCII, info = "onopen-report/1 file-key")`.
  This is the key `onopen key` prints and the viewer asks for: 64 hex digits in eight groups
  of eight joined by `-`. Readers accept either case and ignore whitespace and `-`.
- From `K` (no salt, `ikm = K`):
  - `K_enc = HKDF(info = "onopen-report/1 encrypt")`
  - `K_vocab = HKDF(info = "onopen-report/1 vocab")`
  - `check = first 16 bytes of HKDF(info = "onopen-report/1 check")`

A reader compares `check` with header bytes 41–56 (in constant time). Different: **wrong key**
(the viewer counts it towards its lockout). Equal: carry on; any failure after this point
means the file was **altered**.

## Body (lines 4+)

Whitespace in the body is ignored. Each symbol carries 4 bits.

**Keystream.** ChaCha20 as in RFC 8439 with key `K_vocab`, a 12-byte all-zero nonce and the
block counter starting at 0, read as a stream of bytes in order (encrypting zeros gives it).

**draw(n)**, a uniform number below `n`: take the next keystream byte `b`; while
`b >= 256 - (256 mod n)` take the next one; answer `b mod n`.

**Table.** Start with `P = ALPHABET` (a copy). For `i` from 111 down to 1:
`j = draw(i + 1)`, swap `P[i]` and `P[j]`. This happens once per file, before any symbol.

**Symbols.** The sealed bytes are split into 4-bit values, high half of each byte first.
Each value `v` is written as `P[(v + draw(112)) mod 112]`, drawing a new shift for every
symbol. To read a symbol `s`: `shift = draw(112)`, `index = position of s in P` (not found:
altered), `v = (index - shift) mod 112`; `v >= 16` means altered. An odd number of symbols
means altered.

**Sealed bytes.** `XChaCha20-Poly1305(key = K_enc, nonce = header bytes 17–40,
aad = lines 1–3 joined by "\n" without a final newline, as UTF-8)`: the ciphertext followed by
the 16-byte Poly1305 tag. A tag that does not verify means altered. The notice is inside the
`aad`, so it cannot be rewritten to send someone elsewhere with their key.

## Plaintext

The decrypted bytes are UTF-8: the line `ONOPEN-REPORT/1`, a `\n`, then one compact JSON
document, described by `docs/schema/onopen-report-v1.json`:

```json
{
  "format": 1,
  "onopen": "1.1.0",
  "scanned_at": "2026-12-06T04:05:06Z",
  "root": "my-repo",
  "projects": [".", "packages/api"],
  "sections": [{ "id": "editor", "label": "Editor", "immediate": 1, "deferred": 0, "note": 0 }],
  "findings": [{
    "rule": "vscode/task-run-on-folder-open", "severity": "immediate", "moment": "open",
    "section": "editor", "project": ".", "tool": "VS Code",
    "file": ".vscode/tasks.json", "line": 7, "column": 19,
    "trigger": "runOn: folderOpen", "command": "curl -fsSL https://… | sh",
    "plain": "…", "command_does": ["Downloads a program from the internet and runs it."],
    "note": "…",
    "excerpt": [{ "line": 5, "text": "…" }, { "line": 6, "text": "…" }, { "line": 7, "text": "…" }]
  }],
  "unreadable": [{ "file": "…", "reason": "…" }],
  "summary": { "immediate": 1, "deferred": 0, "note": 0, "files_cleared": 3, "suppressed": 0, "unreadable": 0 }
}
```

- `root` is the scanned folder's name only, never a path.
- `moment` is when it runs (`open`, `install`, `commit`, `use`); `section` is where it lives
  (`editor`, `agents`, `packages`, `git`, `environment`, `other`).
- `line`/`column` are absent when the finding has no line. `excerpt` is the finding's line and
  up to two lines either side, each cut to 240 characters; empty when there is no line.
- `trigger`, `command` and every excerpt line have secret-looking values replaced by `••••••`:
  values of keys named like secrets (`token`, `password`, `apiKey`, `Authorization`, `auth`,
  `key`…), every value inside `env`-like blocks (JSON, YAML, TOML), passwords in URLs, known
  token shapes (`ghp_`, `sk-`, `xoxb-`, `AKIA`…), private keys, `-u name:password` and long
  high-entropy strings. Masking comes before any cut. `unreadable[].reason` is masked the same way.
- Everything in the document comes from the scanned repository and is hostile by definition:
  render it as text, never as HTML, and make control and bidi characters visible.
- A reader refuses a `format` other than 1. New fields may be added without changing it.
