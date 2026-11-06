# Restore reality: pushing an archive back to a phone

> ## The one thing to know
>
> **You cannot take a merged or edited archive from this tool and restore it onto
> a phone.** The key will be accepted. The import will then start, display no
> progress, and never finish — indefinitely.
>
> This is an **open, unsolved problem**. It is not a configuration mistake, not a
> missing flag, and not something a future version of this repository is known to
> be able to fix. Do not build a plan, a migration, or an expectation on it.

If you are here because you want your merged history on your phone: read
[§7 What to do instead](#7-what-to-do-instead) and stop. The rest of this document
exists so that nobody has to rediscover the dead end.

---

## 1. What "restore" means here

WhatsApp's restore flow, after you reinstall and verify your number, looks for a
backup file in local storage (or Google Drive), asks for the end-to-end key if
the backup is encrypted, and then imports the message store into the app's
private database.

There are **two separate gates** in that flow, and they fail independently:

| Gate | What it checks | Status for a synthetic archive |
|---|---|---|
| **Key validation** | Can the app decrypt the file with the key you typed? | **Passes** — with the acceptance recipe below |
| **Import** | Will the app actually ingest the decrypted store? | **Fails silently** — it loops forever |

Almost all public writing on this subject only ever reached gate 1 and concluded
"it works". It does not. Getting the key accepted is the easy half.

---

## 2. The three established facts

Each of these is an **observation** from a real restore campaign (21 October –
5 November 2026) against WhatsApp Android build **2.26.42**, not a theory.

### Fact 1 — A backup WhatsApp itself produced restores fine

Staging an untouched backup file that a WhatsApp install had generated on its own
restored normally and completely: visible percentage progress, hundreds of
megabytes written in about ninety seconds, "restore complete", full history in
the app. Repeated and confirmed.

This is the control case. It establishes that the device, the account, the key
entry, the file staging location and the overall procedure were all correct.

### Fact 2 — A synthetic/merged/re-encrypted archive gets its key ACCEPTED, then the importer silently loops

Using the acceptance recipe (§3), a re-encrypted merged archive reaches:

- key accepted — the app moves past the key screen and says it is restoring
  messages;
- then: **no progress percentage ever appears**, disk writes trickle at kilobytes
  per minute instead of megabytes per second, CPU burns, and the operation never
  completes.

In the longest observation this state was left running for **13.5 hours**. In ten
of those hours it wrote about **6 MB** total and consumed roughly 190 CPU-minutes.
The control case (Fact 1) finished in 90 seconds. It is not slow — it is stuck.

The loop reproduced on **every** synthetic candidate tried, including one built on
the phone's **own native schema** with only merged rows added. That rules out the
obvious hypotheses: it is not a schema-version mismatch, and it is not the merge
logic producing a malformed database.

The conclusion drawn, and still the best available explanation: **build 2.26.42
has an undocumented importer gate that distinguishes files the WhatsApp app
produced from files anything else produced**, and it refuses the latter by
hanging rather than by reporting an error.

### Fact 3 — Therefore this is unsolved

The avenue was pursued to exhaustion within that campaign and abandoned in favour
of the fallback in §7. **No one has demonstrated a synthetic-archive restore on
this build.** This repository does not claim to, and no part of its code path is
advertised as doing so.

---

## 3. The acceptance recipe — what it is, and what it does *not* buy you

Re-encrypting a plaintext store into a crypt15 file that build 2.26.42 will
*accept the key for* requires two non-obvious things beyond correct AES-256-GCM:

> **CORRECTED 2026-11-06 — read this before using the recipe below.** Direct
> measurement of genuine app-written backups refuted both halves of the recipe as
> originally written. See §3a. The short version: the final 16 bytes are
> `md5(everything before them)` and must be **computed**, never copied; and the
> zlib level is **not** an invariant.

1. ~~**zlib compression level 1** — the stream must begin `78 01`; levels 6/9
   (`78 9C`, `78 DA`) cause the app to reject the key.~~ **REFUTED.** Genuine
   app-written WhatsApp backups were measured carrying **`78 da` (FLEVEL 3)** —
   a 4.5 MB backup used `78 da` while a 288 MB backup from build 2.26.42.74 used
   `78 01`. WhatsApp's own files disagree on compression level, so level cannot be
   what the app validates. The key rejections attributed to zlib level were almost
   certainly caused by the trailer being wrong (item 2).
2. ~~**The original file's 16-byte trailer**, preserved verbatim.~~ **WRONG
   PROCEDURE.** Those 16 bytes are a checksum of the file's own contents
   (§3a), so a donor file's trailer is valid *only* if the payload is byte-identical
   to that donor's. Copying it onto a modified payload produces an invalid file.
   It must be **computed**.

Additionally the header protobuf is copied byte-identical from the source file,
with only the 16-byte IV slot at `[8:24]` replaced.

This is implemented in `Utility/decryptor.py`:

```python
Decryptor().encrypt_crypt15(
    plaintext_db,          # raw SQLite bytes
    e2e_key_hex,           # 64-hex-char E2E key (placeholder in docs, never a real one)
    reference_header,      # the original crypt15 header, including its length varint
    trailer=original_last_16_bytes,
)
```

**What the recipe buys you:** the key screen passes. That is all.

**What it does not buy you:** an import that completes. Facts 2 and 3 were
observed *with* the recipe applied correctly. The recipe is the solution to a
different problem than the one you probably care about.

---

## 3a. The container checksum (measured 2026-11-06)

**The final 16 bytes of a WhatsApp backup are `md5()` of every preceding byte.**

That is a keyless property — no backup key is needed to check or compute it:

```bash
# These two values are equal for every file WhatsApp wrote.
head -c $(( $(stat -c %s FILE) - 16 )) FILE | md5sum      # computed
tail -c 16 FILE | xxd -p                                   # stored
```

Measured across the local corpus:

| Files | Checksum matches |
|---|---|
| 7 app-written backups (both crypt14 **and** crypt15, three writer builds) | **7 / 7 match** |
| 9 backups produced by the merge tooling | **0 / 9 match** |

It holds on a crypt14 file with a 196-byte header and even on a file the current
key cannot decrypt — confirming the field is outside the encryption entirely.

**Proven by construction, not just by correlation.** Taking a genuine backup,
decrypting it to its compressed stream, then re-encrypting *that same stream*
under the file's own IV and header reproduces the ciphertext, the GCM tag **and
the final 16 bytes** — `sha256(rebuilt) == sha256(original)`. Verified on two
independent controls: a 4.5 MB backup and the 288 MB backup written by build
**2.26.42.74** itself.

Three things follow:

1. **The container writer was always correct.** Header layout, IV placement,
   AES-256-GCM and the tag all reproduce bit-for-bit. The checksum was the only
   container-level defect.
2. **No AAD is used.** The GCM tag reproduces identically without any associated
   data, so the header is *not* covered by the authentication tag. This is exactly
   why a wrong checksum is compatible with the key being accepted — the two are
   checked by different things, in different places.
3. **Compression need not match.** WhatsApp's deflate implementation is not stock
   zlib (its stream beats stock level 9), so byte-identical compression is not
   reproducible — and does not need to be. Any valid deflate stream inflates to
   identical bytes.

### Why nine attempts never caught it

The merge tooling appended **16 zero bytes** instead of a checksum. The only
verification in place was a decrypt round-trip, and that decryptor treats the tail
as a 32-byte footer, slicing the GCM tag from `[-32:-16]` — it **never reads the
final 16 bytes at all**. The check was structurally blind to the single field that
was wrong, which is why the defect survived nine attempts and a passing round-trip
test.

The lesson generalises: a round-trip through your own reader cannot detect a field
your own reader ignores. Validate against the *foreign* producer's output, not
against yourself.

### Known defect in this repository

`Decryptor.encrypt_crypt15()` still defaults `trailer` to 16 zero bytes and its
docstring still describes copying a donor's trailer. Both are now known-wrong per
the above. The correct behaviour is to compute `md5(header + ciphertext + tag)`
and append that. This is **not yet fixed in code** — the fix needs accompanying
tests to hold the 100% line+branch gate, and a deliberately-broken-checksum
negative control. Until it lands, treat `encrypt_crypt15()` output as producing an
**invalid container** unless you compute and append the checksum yourself.

---

## 4. What was tried

The full chronology, so that no one repeats it:

| # | Approach | Outcome |
|---|---|---|
| 1 | Plain restore of a merged archive, first attempt | No restore prompt at all — the app's storage permissions were off. Fixed; not a format problem |
| 2 | Automated registration drive | Succeeded, but revealed that number fields on some OEM registration screens silently drop programmatic input (`input text`, key events, alternative IMEs) — physical typing required |
| 3 | Manual key entry by hand into the 16-box key screen | Garbled across the boxes; "incorrect key" twice. **Not** a format problem — a transcription problem |
| 4 | Scripted key entry (type into box 0, dump-verify all 16 boxes, then confirm) | **Key accepted.** Import then ran 13.5 h without completing → the loop (Fact 2) |
| 5 | **Control:** staged a backup the app had itself produced | **Restored perfectly** (~243 MB in ~90 s). Proved the difference is the file's provenance/format, not the key, device, or procedure |
| 6 | Earlier merged candidates re-tried on the newer build | **Key rejected** on 2.26.42 — this is what led to root-causing the acceptance recipe |
| 7 | Acceptance recipe applied (zlib level 1 + original 16-byte trailer) | **Key accepted again** — and the importer looped identically. Several candidate files, same result |
| 8 | Archive rebuilt on the phone's **own native schema**, merged rows added to it | Key accepted; **loops identically**. This is the attempt that eliminated "schema mismatch" as the cause and produced the importer-gate conclusion |
| 9 | Fallback: staged the phone's own app-made backup, accepted the data gap | Restored; phone working. See §7 |

Things tried in support of the above that are worth knowing: forcing the app to
stay foregrounded and whitelisting it from battery optimisation prevented the OS
from killing the import, but did **not** stop the loop — so OS throttling is not
the cause either.

---

## 5. How to tell a real import from the loop

Do not wait overnight to find out. You can distinguish the two states within
minutes by watching how fast the data partition grows:

```bash
# Repeat every ~60 s while a restore is "running"
adb shell df /data
```

| Signal | Healthy import | The loop |
|---|---|---|
| Disk growth | **MB per second** | **KB per minute** |
| Progress percentage in the UI | shown and advancing | **never appears** |
| Completion | minutes | never |

(These are read-only `adb shell df` observations. Nothing in this repository
writes to a device.)

---

## 6. What this repository actually exposes

Be clear about the surface, because the gap between "there is a function" and
"there is a feature" is exactly where false claims come from:

- `Utility/decryptor.py` provides **`encrypt_crypt15()`** — a library function
  that produces a correctly-formatted, key-acceptable crypt15 file. It is tested
  for round-trip correctness (encrypt → decrypt → identical bytes) and for the
  recipe's byte-level requirements.
- **There is no `wv.py encrypt` subcommand.** The CLI has exactly six:
  `acquire`, `decrypt`, `reconcile`, `gaps`, `verify`, `view`.
- **There is no restore, push, or write-to-device command anywhere**, and none is
  planned while §2 stands. Nothing in this project modifies a connected phone.

So `encrypt_crypt15()` is a research instrument and a round-trip test fixture. It
is not a restore path, and the repository does not wire it into one.

---

## 7. What to do instead

This is the workflow that actually works, and it is the one this project is built
around:

1. **Let the phone restore from its own backup.** Reinstall, verify, and restore
   the backup WhatsApp itself made. That works (Fact 1), and you get a working
   phone with whatever history that backup contains.
2. **Keep the complete merged archive on the PC**, built with
   `wv.py reconcile` and proven with `wv.py verify`. The PC archive is the
   superset — it holds everything from every source, including messages the
   phone's own backup does not have.
3. **Use `wv.py gaps` to know exactly what the phone is missing**, per chat, with
   counts. The difference becomes a documented, quantified fact rather than an
   uneasy feeling.
4. **Read the full history in the viewer** (`wv.py view`), which is what the
   viewer is for.

The honest trade this project makes: **the phone gets a working WhatsApp; the PC
gets the complete history; the gap between them is measured and reported rather
than silently closed.** That is a real capability. Pretending the gap can be
pushed onto the phone would not be.

---

## 8. Open leads (all untested)

Listed so the next person starts ahead, not so anyone thinks a fix exists. **None
of these has been tried. Each may simply not work.**

- **An older WhatsApp build.** The gate was observed on 2.26.42; an earlier build
  (2.26.40 or below) may import synthetic files, after which the phone's native
  device-transfer feature could carry the result forward. Unverified — and
  side-loading an old build has its own risks.
- **Device-to-device transfer** instead of backup restore, which uses a different
  ingestion path. Unverified.
- **A correctly computed container checksum.** This is now the leading lead and it
  has **never been tested on a device**. Every one of the nine attempts staged a
  file whose final 16 bytes were wrong — zeros, or a donor's checksum against a
  changed payload (§3a). So the earlier claim that "it is not the trailer" was
  never actually established: the trailer was never once correct. A rebuild with a
  computed checksum is the obvious next experiment. Calibrated honestly:
  **necessary for a well-formed file ~85–92%; sufficient to make the import
  complete ~40–60%.** The one published precedent suggests a correct checksum
  *relocates* the stall (0% → 24%) rather than ending it.
- **Whatever else 2.26.42 checks that distinguishes an app-made file.** It is not
  the key, not the compression level, and not the schema. It might be a signature,
  a counter, a server-side attestation, or row-level content. Note the ~190
  CPU-minutes burned while writing ~6 MB is **still unexplained by every
  hypothesis**, including the checksum one — which is the strongest single reason
  not to treat any fix as a guaranteed cure.
- **Future builds** may behave differently in either direction, including removing
  a path that currently works.

If you investigate any of these, **report what you measured, including the
negative results.** A negative result here is worth as much as a positive one.

---

## 9. Scope of these claims

In the interest of not overstating the *negative* either:

- All observations come from **one** restore campaign, on **two** Android
  handsets, against WhatsApp Android build **2.26.42** (with earlier attempts on
  the build that preceded it), in October–November 2026.
- They are **not** a proof about every build, every OEM, iOS, or WhatsApp
  Business. They are a well-documented reproducible failure on the build that was
  current at the time.
- Confidence that synthetic-archive restore does not work on **2.26.42**:
  very high (~95%) — nine attempts, a working control case, and the failure
  reproducing across every candidate including a native-schema build.
- Confidence that **no** build or path exists where it could work: **low.** That
  is an open question, which is why §8 exists.

---

## 10. Rule for contributors

**Never write a doc line, README claim, docstring, commit message, or test name
that says or implies a synthetic, merged, or re-encrypted archive can be restored
to a phone.**

It cannot, as far as anyone here has been able to measure. If you find otherwise,
the burden is a reproducible demonstration — the build number, the exact file, the
telemetry from §5 showing MB/s growth, and a completed restore — not an
inference from the key being accepted.
