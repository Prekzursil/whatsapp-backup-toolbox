# Getting a decryptable backup and its key

This is the practical guide: how to end up with a file this tool can read, and
what to do when it refuses.

You need **two** things, and they must match each other:

1. **An encrypted backup file** — `msgstore.db.crypt14` or `msgstore.db.crypt15`.
2. **The key for that exact file** — a 64-hex-character E2E key (crypt15) or a
   158-byte key file (crypt14).

A key from one account, or from after a backup was re-made, will not open an
older file. If decryption fails, mismatched key/file is by far the most likely
cause.

> **Every key in this document is a placeholder.** Strings like
> `0000…0000` are examples, not working keys. Never paste a real key into a
> file you commit, an issue, a log, or a chat message.

---

## 1. The three formats

| Format | How it is encrypted | Key you need | Supported here? |
|---|---|---|---|
| **crypt12** | Older AES-256-GCM scheme, device key file | 158-byte key file | **No** — not in the CLI or `Utility/decryptor.py`. See [crypt12](#crypt12-is-not-supported) below |
| **crypt14** | AES-256-GCM (and an older AES-256-CBC+PKCS7 variant) over `zlib(sqlite)`, device key file | 158-byte key file (`key` / `encrypted_backup.key`) | **Yes** |
| **crypt15** | HKDF-derived AES-256-GCM over `zlib(sqlite)`; the "end-to-end encrypted backup" era | 64-hex-character E2E key | **Yes** |

### How to tell which one you have

The filename extension is usually right, and the tool checks the content too:

```bash
python -I -X utf8 -c "import sys; sys.path.insert(0,'.'); from Utility.decryptor import Decryptor; print(Decryptor().detect_format(sys.argv[1]))" msgstore.db.crypt15
```

It prints exactly one of `crypt15`, `crypt14`, `plaintext`, `unknown`.

- `plaintext` means the file is already an unencrypted SQLite database — open it
  directly, there is nothing to decrypt.
- `unknown` means the new decryptor does not handle it. crypt12 lands here.

Technically, a crypt15 file is recognised by the protobuf header prefix
`08 01 1a 12 0a 10` after a length varint; a modern crypt14 by a header starting
`08 00`. Files with no recognisable header fall back to the extension.

### Is the file intact? Check it without the key

Every backup WhatsApp writes ends with a 16-byte integrity **seal**: the final 16
bytes are `md5()` of every byte before them. Nothing secret is involved, so you
can check a file *before* you go looking for the key — and WhatsApp's own
importer checks the same thing, so a file that fails this is one the app will
refuse (see [restore-reality.md §3a](restore-reality.md)).

```bash
# Equal → the container is intact.  Different → truncated, corrupted, or not
# written by WhatsApp.
head -c $(( $(stat -c %s msgstore.db.crypt15) - 16 )) msgstore.db.crypt15 | md5sum
tail -c 16 msgstore.db.crypt15 | xxd -p
```

Or with this repository, which prints both halves for you:

```bash
python -I -X utf8 -c "import sys; sys.path.insert(0,'.'); \
from Utility.decryptor import verify_seal; print(verify_seal('msgstore.db.crypt15'))"
# (True,  computed, stored) → intact
# (False, computed, stored) → the two digests differ; see above.  Both are
#                             returned either way, so you can see what it stored
#                             versus what it should have stored.
```

Measured on 2026-11-06 across a 24-file local corpus: **11 of 11** files written
by WhatsApp itself pass this check (crypt14 and crypt15, several writer builds),
including one whose key was no longer available — the seal sits outside the
encryption. It is the cheapest possible answer to "did my copy finish?".

### crypt12 is not supported

Verified behaviour, not a guess:

```
$ python wv.py decrypt msgstore.db.crypt12 --key <key>
error: 'msgstore.db.crypt12' is not a recognised crypt14/crypt15 backup
$ echo $?
1
```

The vendored legacy decrypter under `decryption/dbs/` *does* contain a crypt12
code path (`check_crypt12`), and the GUI reaches it when the new detector returns
`unknown` **and** you tick the *Encrypted* checkbox. That path is **untested in
this repository** — there is no crypt12 fixture and no test for it. If you try
it, treat the result as unverified and keep your original file. A crypt12 backup
is old enough that re-making a current backup on the phone is usually the better
move.

---

## 2. Getting the backup file

### Option A — a local backup already on the Android phone

WhatsApp writes a local nightly backup to shared storage, where it is readable
**without root**:

```
# Modern (Android 11+, scoped storage)
/sdcard/Android/media/com.whatsapp/WhatsApp/Databases/

# Legacy (older Android / older WhatsApp)
/sdcard/WhatsApp/Databases/
```

In that directory you will find:

```
msgstore.db.crypt15          # the newest backup
msgstore-2026-11-04.1.db.crypt15   # dated rotations (usually ~7 kept)
```

Contact names live in a separate database, next to the app data rather than in
`Databases/`:

```
/sdcard/Android/media/com.whatsapp/WhatsApp/Databases/wa.db   (if present)
```

`wa.db` is optional. Without it the viewer shows phone numbers instead of names.

**To force a fresh backup first** (recommended, so the file includes today's
messages): on the phone, *WhatsApp → Settings → Chats → Chat backup → Back up*.
Wait for it to finish before copying the file.

Copy the file off the phone with MTP/USB file transfer, or with the next option.

### Option B — pull it with this tool over ADB

```bash
# One phone attached, USB debugging authorised
python wv.py acquire --adb --out acquired/

# Several attached → name one
python wv.py acquire --adb --serial ABC123XYZ --out acquired/

# Skip the (often very large) Media tree
python wv.py acquire --adb --no-media --out acquired/
```

Output lands in `acquired/<serial>/Databases/` and `acquired/<serial>/Media/`.

Prerequisites: `adb` on `PATH`, *Developer options → USB debugging* enabled on
the phone, and the USB-debugging prompt accepted on the phone's screen.

This command only **reads** from the device. It does not install anything, clear
anything, or write to the phone.

> **Unverified:** the ADB path is exercised in the test suite against fakes only.
> No test touches a real device. Behaviour on your specific phone, Android
> version and WhatsApp build is not something this project has measured.

### Option C — an iOS device, via an iTunes/Finder backup

iOS gives you `ChatStorage.sqlite` rather than `msgstore.db`, extracted from a
local (not iCloud) backup:

```bash
# Newest local backup found automatically
python wv.py acquire --itunes --out acquired/

# Or name one
python wv.py acquire --itunes --backup "C:/Users/you/Apple/MobileSync/Backup/<id>" --out acquired/
```

Typical backup locations:

| OS | Path |
|---|---|
| Windows | `%APPDATA%\Apple Computer\MobileSync\Backup\` or `%USERPROFILE%\Apple\MobileSync\Backup\` |
| macOS | `~/Library/Application Support/MobileSync/Backup/` |

Make the backup **unencrypted** in Finder/iTunes, or the extractor cannot read
the files. Pre-iOS 9 (`Manifest.mbdb`) backups are rejected with a clear error.

> **Unverified:** like the ADB path, the iTunes path is tested against synthetic
> manifests only.

### Option D — a file you already have

```bash
python wv.py acquire --manual path/to/msgstore.db.crypt15
```

Accepts `msgstore.db`, `ChatStorage.sqlite`, and `msgstore.db.crypt14/15`.

---

## 3. Getting the key

### For crypt15: the 64-digit end-to-end encryption key

This is 64 hexadecimal characters — 32 bytes of key material — shown on the
phone in groups of 4 digits.

**Where to find it on the phone:**

> WhatsApp → **Settings** → **Chats** → **Chat backup** →
> **End-to-end encrypted backup**

What you see there depends on how the backup was secured when it was turned on:

| What the phone shows | What it means for you |
|---|---|
| A **64-digit encryption key** you can view/copy | This is exactly what you need. Transcribe all 64 characters. |
| Only a **password** prompt | WhatsApp derived the key from your password and **does not display it**. These tools cannot derive the key from the password. You must switch the backup to use a 64-digit key, then let WhatsApp make a **new** backup — and that new key only opens backups made *after* the switch, not your old file. |
| End-to-end encrypted backup is **off** | Your local backups are crypt14, keyed by the device key file — see the next section. |

**Transcribing it correctly matters.** The key is displayed as blocks of 4; a
single wrong character means `GCM authentication failed` and nothing else. If you
type it by hand, read it back before using it. Strip spaces — the tool accepts
only the 64 hex characters:

```
# Placeholder, 64 hex characters. NOT a real key.
0000000000000000000000000000000000000000000000000000000000000000
```

Keep it in a file rather than in your shell history:

```bash
# write the key to a file, then
python wv.py decrypt msgstore.db.crypt15 --key ./e2e-key.txt
```

Or let the tool prompt you — the input is hidden and never reaches your history:

```bash
python wv.py decrypt msgstore.db.crypt15
# E2E key (64 hex chars, input hidden):
```

### For crypt14 (and crypt12): the 158-byte key file

The key is not something you can read off a screen. It is a binary file the app
keeps in its private storage:

```
/data/data/com.whatsapp/files/key
```

Inside it, byte range `[126:158]` is the AES-256 key and `[30:62]` is a signature
that must match bytes `[15:47]` of the backup file — which is why a key file from
a different account or a re-registered install will not work.

Getting that file requires **root**, a full device backup from an era when
`adb backup` still worked for WhatsApp, or a third-party key extractor.
**This project ships no key extractor** — `libs/` is empty of one, and none is
vendored. That is deliberate: such tools install an old WhatsApp APK on your
phone, and this repository's rule is that it never writes to a device.

If you have the file:

```bash
python wv.py decrypt msgstore.db.crypt14 --key ./key
```

Note the asymmetry in the `--key` argument:

- **crypt15** → `--key` is the hex key *or* a file containing the hex key.
- **crypt14** → `--key` must be the **path** of the 158-byte binary key file. A
  hex string is rejected.

> **Unverified:** the crypt14 path was validated against **one** real 2026 backup
> during development (header 196 bytes, IV at offset 67) plus unit fixtures. Other
> crypt14 variants in the wild are handled by trying a list of known IV/data
> offset pairs and then brute-forcing, which may or may not succeed on yours.

---

## 4. Decrypting

```bash
# crypt15
python wv.py decrypt msgstore.db.crypt15 --key ./e2e-key.txt
# → decrypted crypt15 -> msgstore.db.crypt15-decrypted.db (123456789 bytes, SQLite ok=True)

# crypt14
python wv.py decrypt msgstore.db.crypt14 --key ./key

# choose the output path
python wv.py decrypt msgstore.db.crypt15 --key ./e2e-key.txt --out plain.db

# never prompt, fail instead (for scripts and CI)
python wv.py decrypt msgstore.db.crypt15 --no-prompt
```

Exit codes: `0` success · `1` decryption or file error · `2` usage error (e.g. no
key available and no terminal to prompt on) · `130` interrupted with Ctrl-C.

Errors print as a single `error: …` line rather than a traceback. If you are
filing a bug, set `WV_TRACEBACK=1` to get the real traceback — and redact the key
before pasting anything.

The `SQLite ok=True` in the success line is a real check — the first 16 bytes of
the output are compared against the SQLite magic. If it says `False`, something
is wrong even though decryption "succeeded".

**In the GUI**, the same thing happens without writing a file: pick the
`.crypt14`/`.crypt15` file, tick **Encrypted**, put the key (crypt15) or the key
file's path (crypt14) in the **Key** field, press **LOGIN**. The plaintext stays
in memory — no `-decrypted.db` is written for these two formats.

---

## 5. Failure modes and what actually causes them

These are the real messages the code emits, with their real causes.

| Message | Real cause | Fix |
|---|---|---|
| `'<file>' is not a recognised crypt14/crypt15 backup` | Format detection returned `unknown`. crypt12, a truncated download, a renamed non-backup file, or an `.opus`/media file picked by mistake | Confirm the format (see §1). For crypt12, make a fresh backup on the phone instead |
| `file is already a plaintext SQLite database; nothing to decrypt` | You pointed `decrypt` at an already-decrypted store | Skip decryption; use `reconcile` / `view` directly |
| `GCM authentication failed (wrong E2E key or corrupted file).` | **The overwhelmingly common one.** Wrong key, a typo in the 64 hex characters, a key from after the backup was re-made, or a file truncated mid-copy | Re-read the key off the phone character by character. Re-copy the file and compare sizes. Confirm the file and key come from the same account and era |
| `The E2E key must be 64 hex characters (32 bytes), got N characters.` | Spaces, newlines, or an incomplete transcription. WhatsApp shows the key in blocks of 4 and it is easy to drop one | Strip all whitespace; count to 64 |
| `The E2E key is not valid hex.` / `must be a 64-character hex string` | A non-hex character slipped in — typically `O` for `0`, `l` for `1`, or a stray quote | Retype the suspect characters |
| `crypt15 file must be at least 131 bytes` / `crypt15 file truncated after header` / `crypt15 header varint is truncated` | The file is truncated — an interrupted MTP copy or an incomplete ADB pull | Re-copy. Compare byte sizes on phone and PC |
| `decrypted payload is not a zlib stream` | GCM verified but the plaintext is not `zlib`. Usually a non-message-store crypt15 file (e.g. a different database) or an unusual payload variant | Confirm you have `msgstore`, not another crypt file |
| `decompressed payload is not a SQLite database` / `zlib decompression failed` | Decrypted and inflated, but the result is not SQLite — a partially corrupted backup | Try an older dated rotation from `Databases/` |
| `The key file must be 158 bytes, got N.` | Not the WhatsApp key file, or it was truncated/altered in transit | Re-extract it; copy in binary mode |
| `The signature of key file and backup file mismatch.` | crypt14 key file belongs to a **different** account or install than the backup | Use the key file from the same device/install as the backup |
| `Could not decrypt the crypt14 file with any known offset pair (wrong key file or unsupported variant).` | Right key file length and signature, but the header layout is one the offset list and brute-force did not crack | Report it with the file's size and first 64 bytes (**not** the key) |

A note on what is *not* a cause: the tool never contacts the network, so a
decryption failure is never a connectivity or account-status problem. The key and
the file are the only inputs.

---

## 6. Key hygiene

- **Never commit a key.** Not in a test fixture, not in a doc, not in an issue
  reproduction. Use obviously-fake placeholders like the all-zero string above.
- **Prefer the hidden prompt or a key file** over `--key <hex>` on the command
  line — shell history and process lists are both readable.
- **Do not paste your key into a chat or a bug tracker.** Anyone with the key and
  a copy of your backup can read every message in it.
- Keep **originals read-only**. Decrypt to a copy. The decrypt step never
  modifies its input, but a mistaken `--out` can overwrite something else.
- If you believe a key has been exposed, the fix is on the phone (turn the
  end-to-end encrypted backup off and on again to establish new key material) —
  there is nothing to rotate on the PC side.

---

## Next

- [docs/architecture.md](architecture.md) — how decrypt, reconcile, verify and
  gaps fit together, and what the zero-loss proof really proves.
- [docs/restore-reality.md](restore-reality.md) — read this before assuming you
  can push a merged archive back onto a phone. You cannot.
- [docs/limitations.md](limitations.md) — what is unrecoverable and what is
  unverified.
