# Architecture

A short map of what the modules are, how data flows between them, and — most
importantly — **exactly what the two guarantees do and do not prove**.

---

## 1. Module map

| Module | Role | In the coverage gate? |
|---|---|---|
| `Utility/acquisition.py` | Get archives off devices: ADB (Android), iTunes/Finder backup (iOS), manual file import. Pure stdlib (`subprocess`, `sqlite3`, `plistlib`) | **Yes** |
| `Utility/decryptor.py` | crypt14 / crypt15 detection, decryption, and crypt15 re-encryption — including the keyless 16-byte container seal (`compute_seal` / `verify_seal`) that WhatsApp's own importer enforces, see [restore-reality.md §3a](restore-reality.md). Uses `pycryptodomex` | **Yes** |
| `Utility/reconciler.py` | Merge N `msgstore.db` archives into one canonical store; the zero-loss proof; the gap report; and the opt-in payload pre-flight / repair (`preflight()`, `repair()`, see [restore-reality.md §5a](restore-reality.md)) that no command calls for you. Pure `sqlite3` | **Yes** |
| `Utility/removal_manifest.py` | The manifest a re-keyed-duplicate removal writes (exclusive create, fsync'ed before the removal commits) and `verify --accept-removed` reads; a rolled-back run's manifest is renamed to `*.rolled-back.json`. Pure stdlib | **Yes** |
| `Utility/sqlite_uri.py` | Read-only SQLite URIs that create nothing beside the file (`immutable=1` whenever that hides nothing) | **Yes** |
| `Utility/Utils.py` | Small helpers (emoji font markup, path quoting) | **Yes** |
| `Utility/observer.py` | Observer base class for the GUI's MVC wiring | **Yes** |
| `wv.py` | The CLI. Wires the three modules above behind `acquire`, `decrypt`, `reconcile`, `gaps`, `verify`, `view` | **Yes** |
| `Model/archive_session.py`, `Model/gap_report.py` | Kivy-free extractions of GUI logic (the "user picked a file and typed a key" decision tree; gap-report presentation), so they can be tested headlessly | **No** — outside the gate, but they **do** have headless tests |
| `main.py`, `View/`, `Controller/`, the rest of `Model/`, `dbs/`, `decryption/`, `libs/` | The Kivy UI itself — screens, widgets, rendering, the app object — plus the schema adapters and the vendored legacy decrypter | **No** — tracked separately, **no automated tests** |

Two deliberate design rules hold across the gated modules:

- **No UI imports.** `Utility/*` and `wv.py` import nothing from Kivy or any
  toolkit, so they run in tests, batch jobs, and CI without a display.
- **Nothing writes to a device.** Acquisition reads over ADB; it never installs,
  pushes, clears, or modifies anything on a phone. There is no restore path at
  all (see [restore-reality.md](restore-reality.md)).

---

## 2. Data flow

```
  acquisition.py                decryptor.py              reconciler.py
 ┌──────────────┐            ┌────────────────┐         ┌──────────────────┐
 │ ADB pull     │            │ detect_format  │         │ ingest (per src) │
 │ iTunes       │─ crypt14 ─▶│ decrypt_crypt14│─ .db ──▶│ dedup (jid,key)  │
 │ manual       │   crypt15  │ decrypt_crypt15│         │ orphans excluded │
 └──────────────┘            └────────────────┘         └────────┬─────────┘
        │                            ▲                           │
        └── plaintext .db ───────────┘ (nothing to do)            ▼
                                                      Reconciled-store.db
                                                                  │
                                            ┌─────────────────────┼──────────────────┐
                                            ▼                     ▼                  ▼
                                    verify_zero_loss        gap_report           Viewer GUI
                                    (set-proof, exit 0/1)   (per-chat diff)      (wv.py view)
```

Each arrow is a separate CLI invocation producing a file you can inspect with any
SQLite tool. Nothing is hidden inside a single opaque pipeline.

---

## 3. Message identity

Everything in the reconciler rests on one definition:

> **A message is identified by the pair `(chat jid raw_string, key_id)`.**

- Chats are matched across archives by `jid.raw_string`, compared **exactly** —
  no normalisation, no fuzzy matching.
- `key_id` is WhatsApp's own per-message identifier, which is why the same
  message pulled from two different phones deduplicates correctly.
- A message whose `key_id` is `NULL` cannot collide with anything, so ingest
  **always inserts it**.
- An **orphan** is a message whose `chat_row_id` points at a chat that does not
  exist, or at a chat whose `jid` row is unresolvable (missing, `NULL`, or empty
  `raw_string`). Orphans are **counted and excluded** — never inserted, never
  silently dropped without a number.

On insert, rows get a fresh `_id`, a remapped `chat_row_id` and
`sender_jid_row_id`, and a fresh `sort_id` continuing from the target's maximum.
`message_media` rows are copied for inserted messages with their pointers
remapped.

Sources are opened **read-only** (`file:…?mode=ro`), each ingest runs in a single
transaction that rolls back on error, and ingesting the target into itself is
refused.

---

## 4. Guarantee 1 — the zero-loss proof

```bash
python wv.py verify Reconciled-store.db source-a.db source-b.db
# exit 0 = PASS, exit 1 = FAIL
```

### What it actually computes

For each source, inside SQLite, over a read-only `ATTACH` of that source:

```sql
SELECT j.raw_string, m.key_id
  FROM source.message m
  JOIN source.chat c ON c._id = m.chat_row_id
  JOIN source.jid  j ON j._id = c.jid_row_id
 WHERE j.raw_string IS NOT NULL AND j.raw_string <> ''
EXCEPT
SELECT j.raw_string, t.key_id
  FROM main.message t
  JOIN main.chat c ON c._id = t.chat_row_id
  JOIN main.jid  j ON j._id = c.jid_row_id
```

`PASS` means this difference is **empty for every source** — unless removal
manifests are passed, see the next subsection.

### With removal manifests (`--accept-removed`, since 2026-11-14)

`wv.py repair --drop-rekeyed-duplicates-from` deletes re-keyed copies and
records each one as `(chat, removed key_id, kept key_id)` in a manifest.
Against the source that carried the copies the plain proof then FAILS —
correctly: by key, a removal and a loss look the same. With
`--accept-removed MANIFEST` an absent pair is accounted for only when the
proof can re-check the repair's own rule against the files:

- the absent source row is an incoming group message (`@g.us`) with no sender
  and non-empty text;
- the named original is still in that chat of the target: incoming, the only
  incoming row carrying its key, named by no other manifest entry;
- original and absent row carry the identical text at the identical instant
  (to the millisecond).

Any other absent pair still fails, and the PASS line says how many pairs were
accounted for this way. What this mode **cannot** prove is that the named
original is the copy's *own* original: two distinct messages with identical
text at the identical millisecond would pass. That tie came from the
reference store the repair used — which must be the store the copies were
converted from. So in this mode `PASS` means "every absent pair is either
present or a removal the repair's rule accounts for", not set containment.
A manifest that cannot be read is refused with exit 2, never read as "nothing
was removed".

### ✅ What this proves

- **Set containment of message identities.** Every `(jid, key_id)` pair belonging
  to a non-orphan message in any source is present in the target. This is a real
  set-difference computed by the database engine — not a row count comparison,
  not a sample, not a checksum that could collide.
- It is **exhaustive over the sources given**: every row of every source is
  considered, not a subset.
- `NULL` `key_id` rows participate in the comparison (SQL set semantics treat
  `NULL` as equal to `NULL` inside `EXCEPT`).
- The orphan exclusion on the source side is the **same** rule ingest uses, so the
  proof and the merge agree on what was in scope.

### ❌ What this does **not** prove

Read this list before quoting a `PASS` as evidence of anything broader.

1. **Field fidelity.** Only the identity pair is compared. If a merged row's text,
   timestamp, sender, status, or media pointer were copied incorrectly, truncated,
   or mangled, the proof **still passes**. The plain proof compares no content
   at all; only the manifest mode above compares text and instant, and only
   for the absent pairs a manifest names.
2. **Count (multiset) equality.** It is a **set** proof. Rows sharing one identity
   pair collapse to a single element — which is possible for `NULL`-`key_id` rows.
   If a source had several such rows and only one reached the target, the proof
   would still pass. Ingest's documented rule is to insert every `NULL`-key
   message, so this is a gap in the *proof's scope*, not an observed loss — but it
   is a gap, and a `PASS` does not close it.
3. **Anything about orphans.** Orphans are excluded by construction. If a source
   contributed many orphans, `PASS` means "nothing in scope was lost", **not**
   "every message in the file was merged". Always read `orphans_excluded` from the
   reconcile report alongside a `PASS`.
4. **A non-vacuous check.** A source with no `message` table, or with no
   `chat`/`jid` tables, is **skipped** ("nothing to prove") and still contributes
   to an overall `PASS`. So `verify` exiting 0 is not by itself evidence that a
   merge happened — point it at the sources you actually merged.

   Verified 2026-11-05, and easy to re-check if this changes:

   ```python
   r = Reconciler(target); r.verify_zero_loss([db_with_no_message_table])  # -> True
   ```

   This is a known gap in the proof's scope rather than a desirable property; if
   the snippet above stops returning `True`, this paragraph is out of date.
5. **Media files.** `message_media` rows are copied, but neither those rows nor
   the media files on disk are covered by the proof.
6. **Provenance.** It proves containment in the target as a whole; it does not
   record or prove which source a given target row came from.
7. **The reverse direction.** Containment is one-way by design: the target is
   meant to be a superset. The proof says nothing about target rows no source has.
8. **Payload well-formedness.** A `PASS` says nothing about whether the merged
   store looks like one WhatsApp wrote. Measured on 2026-11-06, merged stores
   that pass carry duplicate `jid.raw_string` rows, `message_media` rows on
   message types that never carry media, and a receipt state that occurs zero
   times in 603,486 native rows — all invisible to this proof, and the
   duplicate-`jid` one is the defect WhatsApp's importer swallows silently.
   Classes, queries and the native baselines:
   [restore-reality.md §5a](restore-reality.md).

---

## 5. Guarantee 2 — the gap report

```bash
python wv.py gaps Reconciled-store.db live-phone.db
# exit 0 = the two stores cover each other
# exit 1 = gaps exist (diff-like; not an error)
```

### What it actually computes

For each `jid` in the union of both sides, the symmetric set difference of that
chat's `key_id` sets. A chat is reported only if at least one message exists on
exactly one side. The `cause` is classified from whether a **chat row** exists on
each side (not from whether messages exist), and is exactly one of:

| `cause` | Meaning |
|---|---|
| `chat absent on phone` | No chat row for that jid on the phone side |
| `chat absent in archive` | No chat row for that jid in the archive |
| `key_id coverage differs` | Both sides hold the chat; their message sets differ |

### ✅ What this gives you

- A per-chat, **quantified** statement of divergence: how many messages exist only
  on the phone, and how many only in the archive.
- Symmetry — it finds loss in **both** directions, including the case where the
  phone has something the archive does not.
- Determinism: same inputs, same output, sorted by jid.

### ❌ What it does not give you

1. **Row counts.** The numbers are counts of **distinct `key_id`s**, not of raw
   message rows.
2. **Content.** It tells you *how many* and *where*, never *what*. To see the
   messages themselves, open the store in the viewer.
3. **A verdict on which side is right.** A gap is a fact, not a diagnosis. A
   message present only on the phone may be new; one present only in the archive
   may have been deleted on the phone or may never have reached it.
4. **"Never existed" vs "deleted".** Indistinguishable from the databases alone.
5. **Empty-chat nuance.** A chat that exists but holds no messages on one side is
   reported as `key_id coverage differs`, not as absent — a correct but easy
   thing to misread.

---

## 6. Error contracts

The library modules raise typed exceptions rather than returning sentinel values,
so a caller can distinguish causes:

- `Utility/decryptor.py` — `DecryptorError` base, with `UnknownFormatError`,
  `InvalidKeyError`, `DecryptionFailedError`.
- `Utility/acquisition.py` — `AcquisitionError` base, with `AdbNotInstalledError`,
  `AdbCommandError`, `DeviceNotFoundError`, `MultipleDevicesError`,
  `PermissionDeniedError`, `BackupNotFoundError`, `UnsupportedBackupError`,
  `UnsupportedFileTypeError`.
- `Utility/reconciler.py` — `FileNotFoundError` for a missing source,
  `ValueError` for self-ingest or a target whose schema cannot express
  `(jid, key_id)` identity, `sqlite3.Error` for an unreadable database.

One important distinction in acquisition: **expected-but-empty is not an error.**
A device with no WhatsApp directory, or an iTunes backup with no WhatsApp data,
returns a `PullResult` with empty `file_paths` and an explanatory `warnings`
entry — it does not raise.

### CLI exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational failure — bad input, unreadable archive, zero-loss proof failed, **or** `gaps` found a gap (diff-like, not an error) |
| `2` | Bad usage — argparse errors, a `--key` that cannot be resolved, or a `verify --accept-removed` manifest that cannot be read |
| `130` | Interrupted (Ctrl-C); `128 + SIGINT` by shell convention |

Operational failures print a single `error: …` line and **never** a Python
traceback, so a mistyped path does not look like a crash. The exception types
treated as operational are `AcquisitionError`, `DecryptorError`, `OSError`,
`ValueError` and `sqlite3.Error` — each reachable from a plain command line.

Set **`WV_TRACEBACK=1`** in the environment to re-raise instead and get the real
traceback. That is what a bug report needs.

---

## 7. Testing posture

```bash
python -I -X utf8 -m pytest tests/ --cov=Utility --cov=wv --cov-branch --cov-report=term-missing -q
```

What the suite does and does not exercise:

- **Device code is tested with fakes and mocks only.** No test runs `adb` against
  a real phone, and none ever will in this repository — the rule is that tests
  never touch a device.
- **The iTunes path is tested against synthetic manifests**, not real backups.
- **The Kivy UI itself has no automated tests** — screens, widgets, rendering and
  the app object are exercised only by manual use. Some GUI *logic* has been
  extracted into Kivy-free modules (`Model/archive_session.py`,
  `Model/gap_report.py`) that **do** have headless tests, but those modules sit
  **outside** the coverage gate and their coverage percentage is `NOT-CHECKED`
  here — it was not measured by this documentation pass.
- Decryption is tested for round-trip correctness (encrypt → decrypt → identical
  bytes) and for the crypt15 container's byte-level layout. **A round-trip test
  is weaker than it looks:** this exact test passed for nine restore attempts
  while the writer emitted a malformed 16-byte seal, because the reader skips
  that field — so the suite could not see the one defect that mattered
  ([restore-reality.md §3a](restore-reality.md)). Container-level claims are now
  checked against WhatsApp's own output, not only against this repository's
  reader.
- The gated surface is held at **100% line and branch** by
  `[tool.coverage.report] fail_under = 100`. Run the command above for the
  current figure rather than trusting a number written here; see the README for
  what that number means and what it does not.

**Coverage proves a line ran. It does not prove the result was correct.** The
proof-scope limits in §4 and §5 — and the seal defect above, which sat behind a
green suite — are exactly the kind of thing no coverage number can see.

---

## See also

- [decryption.md](decryption.md) — getting a decryptable backup and its key.
- [restore-reality.md](restore-reality.md) — why there is no restore path.
- [limitations.md](limitations.md) — residuals, unrecoverable data, unverified
  claims.
