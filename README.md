# WhatsApp Backup Toolbox

Free, open-source toolbox for **your own** WhatsApp backups. It can:

- **acquire** backups from Android phones (adb) and from unencrypted iPhone (iTunes/Finder) backups
  (its tests so far use fakes and synthetic backups, not a real device);
- **decrypt** crypt14 and crypt15 backups (crypt12 is planned);
- **merge** the histories of several Android phones into one store, with a machine-checkable zero-loss proof by
  message identity (merging an iPhone history directly is planned; merging an older Android store that keeps its
  messages in the flat `messages` table is planned too: until then such a store is not merged, yet the proof can
  still report PASS for it);
- **report gaps**: which messages are missing from where;
- **check and repair** a merged payload for defects WhatsApp's importer rejects silently;
- **re-encrypt** a payload as crypt15 with a correct integrity seal (from Python for now; no command yet);
- **view** a store in a desktop app (Windows; its chat list does not yet show chats that lack a valid last-message
  pointer, which includes every chat a merge creates), or work from the command line (`python wv.py`).

Restoring a merged backup onto a phone has **never worked yet**: see [Honest status](#honest-status).

> **Based on** [whatsapp-msgstore-viewer](https://github.com/absadiki/whatsapp-msgstore-viewer) by
> [absadiki](https://github.com/absadiki) (GPL-3.0), extended into a full backup toolbox.
> This repository: [Prekzursil/whatsapp-backup-toolbox](https://github.com/Prekzursil/whatsapp-backup-toolbox).
> Public test data (being added to the tests): [Joshua Hickman](https://thebinaryhick.blog)'s forensic images —
> [Android 10](https://digitalcorpora.org/corpora/cell-phones/android-10/),
> [Android 13](https://digitalcorpora.org/corpora/cell-phones/android-13-image/) and
> [iOS 17](https://corp.digitalcorpora.org/corpora/mobile/iOS17/), published on Digital Corpora.
>
> Not affiliated with, endorsed by or sponsored by WhatsApp LLC or Meta Platforms, Inc. "WhatsApp" is a trademark
> of WhatsApp LLC and is used here only to describe what this toolbox works with.

<p align="center">
  <img src="./assets/demo/demo_gif_2.gif" alt="Viewer demo">
</p>

---

## Honest status

This section is deliberately first, because this project is easy to overstate.

| Capability | State | Evidence |
|---|---|---|
| Decrypt **crypt15** (64-hex E2E key) | Works | Unit tests + real 2026 backup during development |
| Decrypt **crypt14** (158-byte key file) | Works | Unit tests + one real 2026 backup (`iv=67, db=196`) |
| Decrypt **crypt12** | **Not supported** by the CLI / new decryptor | Verified: `detect_format()` returns `unknown`, `wv.py decrypt` exits 1. A crypt12 code path exists only in the vendored legacy decrypter used by the GUI fall-through, and this repo has **no test for it** |
| Merge several archives into one store | Works | Unit tests, plus a real multi-phone merge during development |
| Zero-loss proof (`wv.py verify`) | Works, **with a precisely bounded meaning** | SQL `EXCEPT` set-proof on `(jid, key_id)` — see [docs/architecture.md](docs/architecture.md) for what it does **not** prove |
| Gap report (`wv.py gaps`) | Works | Symmetric per-chat set-diff; unit tests |
| View a plaintext or encrypted store in the GUI | Works | Manual use. The Kivy UI itself has **no automated tests**; its archive-opening logic was extracted into a Kivy-free module that does have headless tests |
| Pull from an Android phone over ADB | **Unverified against a real device in CI** | Tested against fakes/mocks only — no phone is touched by the test suite |
| Extract from an iOS / iTunes backup | **Unverified against a real device in CI** | Tested against synthetic manifests only |
| Write a **well-formed** crypt15 container | Works | `encrypt_crypt15()` seals the file as WhatsApp does (final 16 bytes = `md5` of all preceding bytes); `verify_seal()` checks any file keylessly. Measured 2026-11-06: 11/11 app-written backups verify, 0/12 containers this project wrote **before** that date do |
| Pre-flight a merged payload for defects WhatsApp swallows silently | Works, **opt-in** | `wv.py preflight` (read-only) → `blocker` / `defect` / `not-checked` findings; `wv.py repair` applies only the fixes you name. **Nothing runs it for you** — `reconcile` does not call it. Measured 2026-11-13 against the phone's own store, row by row: `repair --all` changes no row the phone itself wrote. It is deliberately silent on states a phone-written store also has — see [docs/restore-reality.md §5a](docs/restore-reality.md) |
| **Push a merged archive back onto a phone** | **Has never worked. Open problem.** | Nine attempts: key accepted, then WhatsApp 2.26.42's importer stalls with no progress percentage, forever. Root cause now measured — a 16-byte integrity seal our encryptor filled with zeros, behind an `if` with no `else` in the app's own code. The fix is **untested on a device**; no restore has succeeded. Read [docs/restore-reality.md](docs/restore-reality.md) before you plan anything around this |

**Coverage is measured, not asserted.** See [Tests and coverage](#tests-and-coverage)
for the exact command — run it for the current figure rather than trusting a
number in a document. An earlier claim of "100% coverage, 102 tests green" in this
project's history was **false**: the measured figure was 87%.

---

## What it does

```
   ┌── Android phone (ADB) ──┐
   ├── iTunes/iOS backup ────┤
   └── manual file ──────────┘
              │  acquire
              ▼
      msgstore.db.crypt14/15
              │  decrypt     (64-hex E2E key, or 158-byte key file)
              ▼
         msgstore.db  (plaintext SQLite)
              │  reconcile   (N sources → 1 canonical store)
              ▼
     Reconciled-store.db ──── verify  → zero-loss set-proof
              │           └── gaps    → per-chat phone-vs-archive diff
              │  view
              ▼
          Viewer GUI
```

Each stage is a separate command, so you can stop at any point, inspect the
intermediate file with any SQLite tool, and resume later.

---

## Installation

### Prerequisites

- **Python 3.11+** recommended. `pyproject.toml` still declares `requires-python
  >=3.8`, which is stale: the test suite is run on 3.14 and the pinned
  `protobuf`/`pycryptodomex` versions require a modern interpreter. Treat 3.8 as
  unsupported in practice.
- A C/C++ toolchain is **not** needed on Windows or macOS (wheels exist for all
  pinned dependencies). On Linux, Kivy may need system packages — see the
  upstream note under [Troubleshooting](#troubleshooting).
- `adb` on `PATH` **only** if you want `wv.py acquire --adb`. Everything else
  works without it.

### Install

```bash
git clone https://github.com/Prekzursil/whatsapp-backup-toolbox
cd whatsapp-backup-toolbox

python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate

pip install -e .
```

`pip install -e .` pulls Kivy and KivyMD, which are only needed for the GUI. The
CLI (`wv.py`) and all the library modules are deliberately **Kivy-free** — if you
only want the CLI you can install just the crypto and protobuf dependencies from
`requirements.txt` and skip the UI stack.

---

## Quickstart A — the GUI

```bash
wmv
```

(Equivalently `python main.py`, or `python wv.py view <file>` to open a specific
file. On Windows, `run_wmv.pyw` launches it without a console window.)

On the login screen:

1. **Msgstore file** — point it at either
   - a plaintext `msgstore.db` / `Reconciled-store.db`, or
   - an encrypted `msgstore.db.crypt14` / `.crypt15`.
2. If the file is encrypted, tick the **Encrypted** checkbox to reveal the
   **Key** field, and put in it:
   - for **crypt15**: the 64-hex-character E2E key (or the path of a text file
     containing it);
   - for **crypt14**: the **path** of the 158-byte key file.
3. *(Optional)* **wa.db** — adds contact names. Without it you see phone numbers.
4. *(Optional)* **WhatsApp directory** — the phone's `WhatsApp/` folder, so media
   (images, audio, video) can be opened from inside a chat.
5. Press **LOGIN**.

For crypt14/crypt15 the GUI decrypts **in memory** — no `-decrypted.db` file is
written to disk. Any other encrypted format falls through to the legacy vendored
decrypter, which *does* write `<file>-decrypted.db` next to the original.

## Quickstart B — the `wv.py` CLI

Nine subcommands. Run `python wv.py <command> --help` for the full options of each.

```bash
python wv.py --help
```

### 1. Acquire

```bash
# From a USB-connected Android phone (needs adb; --adb is the default)
python wv.py acquire --adb --out acquired/

# Several phones attached → name one
python wv.py acquire --adb --serial ABC123XYZ --out acquired/

# Skip the (large) Media tree
python wv.py acquire --adb --no-media --out acquired/

# From a local iTunes/Finder backup (newest one is picked if --backup is omitted)
python wv.py acquire --itunes --out acquired/
python wv.py acquire --itunes --backup "C:/Users/you/Apple/MobileSync/Backup/<id>" --out acquired/

# Accept a file you already have
python wv.py acquire --manual path/to/msgstore.db.crypt15
```

`acquire` only **reads** from the device. It never writes to, installs on, or
modifies the phone.

### 2. Decrypt

```bash
# crypt15 — 64-hex E2E key (placeholder below; use your own)
python wv.py decrypt msgstore.db.crypt15 \
    --key 0000000000000000000000000000000000000000000000000000000000000000

# The key may also live in a file (one line of hex)
python wv.py decrypt msgstore.db.crypt15 --key ./e2e-key.txt

# crypt14 — the key argument is the PATH of the 158-byte key file
python wv.py decrypt msgstore.db.crypt14 --key ./key

# Omit --key on a terminal and you are prompted (input hidden)
python wv.py decrypt msgstore.db.crypt15

# Choose the output path
python wv.py decrypt msgstore.db.crypt15 --key ./e2e-key.txt --out plain.db
```

Default output is `<input>-decrypted.db`. Full instructions — including where to
find the backup and the key, and what each failure message really means — are in
**[docs/decryption.md](docs/decryption.md)**.

### 3. Reconcile several archives into one

```bash
python wv.py reconcile Reconciled-store.db phone-a.db phone-b.db iphone.db
```

The target is created if it does not exist. Messages are deduplicated by
`(chat jid, key_id)`; the per-source report prints `inserted`,
`duplicates_skipped`, `orphans_excluded`, `chats_created` and `media_copied`.
Sources are opened **read-only** and are never modified.

### 4. Prove nothing was lost

```bash
python wv.py verify Reconciled-store.db phone-a.db phone-b.db iphone.db
# PASS → exit 0   |   FAIL → exit 1
```

A set-based `EXCEPT` proof. Read [docs/architecture.md](docs/architecture.md) for
the exact scope of the claim — it proves identity-pair containment, **not** that
every field of every row was copied faithfully.

After `repair --drop-rekeyed-duplicates-from` (§7) the proof against the source
that carried the removed copies fails — correctly, because by key a removal and
a loss look the same. Pass the manifest that repair wrote:

```bash
python wv.py verify payload.db source.db --accept-removed payload.db.removed-duplicates.json
```

An absent key then counts as accounted for only under the repair's own rule,
re-checked against the files: the absent row was an incoming group message
with no sender, and its named original is still in the same chat — incoming,
the only incoming row with its key, named by no other entry — with the
identical text at the identical instant. Any other absent key fails the proof,
and so does an entry that breaks any part of that rule. What the proof cannot
check is that the named original is the copy's *own*: that tie came from the
reference store the repair used (§7). Pass **every** manifest a payload has
collected; a damaged one is refused with exit 2, never read as "nothing was
removed".

### 5. Report gaps between a phone and the archive

```bash
python wv.py gaps Reconciled-store.db live-phone.db
# exit 0 = the two stores cover each other
# exit 1 = gaps exist (diff-like exit code, not an error)
```

Prints one line per diverging chat with counts for *only on phone* / *only in
archive* and the cause.

### 6. Check whether a payload is restorable (read-only)

```bash
python wv.py preflight Reconciled-store.db
# exit 0 = every blocker check RAN and found nothing
# exit 1 = a blocker is present, or could not be measured
```

Checks the invariants WhatsApp's own importer enforces. A blocker does **not**
fail loudly on restore — the app catches the `SQLiteConstraintException` per
index and only logs it, leaving a silently de-indexed database. A finding with
an automatic fix names its `repair` flag; one without prints no repair line —
the tool never offers a fix that would have to invent a value, or merge two
contacts on a guess — and a check whose inputs are missing reports
`NOT-CHECKED` rather than `0`.

The payload is opened through a `?mode=ro` URI, so inspecting it cannot change
it — and with `immutable=1` whenever that hides nothing, so it cannot create a
file beside it either (plain `mode=ro` leaves `-wal`/`-shm` next to a WAL-mode
database; measured 2026-11-14 in an archive folder). That matters: the ordinary `Reconciler` constructor adds four merge indexes,
which moves the file's bytes — and therefore the md5 seal of any container built
from it. Measured on a 726,773,760-byte archive: `preflight` left its sha256,
size and mtime identical while reporting 48 duplicate `raw_string` groups and 10
duplicate `jid_key_new_index` 5-tuples.

### 7. Repair a payload (opt-in, mutates the file)

```bash
python wv.py repair payload.db --dedupe-jids
python wv.py repair payload.db --all          # read them first
```

Every repair is off by default and must be named; `repair` with no flags is a
usage error that changes nothing, and `repair` refuses a target that does not
exist or holds none of the msgstore tables (it never creates one — swapped
paths once turned an iPhone `ChatStorage.sqlite` into a msgstore). An
interrupted repair is rolled back, not half-committed. **Copy the file first** —
these archives are records of last resort. Measured on a copy of that same archive: 48/48 groups
collapsed, 48 `jid` rows removed, 1,938 referrers re-pointed across 112
discovered pointer columns, 615,235 `message` rows before and after, and
afterwards zero pointers at a removed row. The app's own
`CREATE UNIQUE INDEX jid_raw_string_index` went from `IntegrityError` to
accepted.

The rule every repair must keep: it may change rows the merge added, never a row
the phone's own WhatsApp wrote. Measured 2026-11-13 against the phone's own
decrypted store, every row of 310 tables matched by `rowid`: on a copy of the
merged payload `--all` deleted or changed **no** genuine row, and on a copy of
the phone's store it changed **no row at all**. The first version of
`--backfill-media-sentinels` failed exactly this check — it rewrote 287,657
genuine cells — and was fixed; see
[docs/restore-reality.md §5a](docs/restore-reality.md). Rows are not the whole
file: that same run left this tool's four merge indexes behind in a store that
had none. Since 14.11.2026 a repair leaves an existing store's index set as it
found it; leftovers from an older run, or a store this tool created itself, are
reported by `preflight` as `tool_indexes_present` and removed by
`--strip-tool-indexes` (included in `--all`).

```bash
# restore the sender of incoming group messages that lost it in a merge
python wv.py repair payload.db --all \
    --backfill-group-senders-from ChatStorage.sqlite   # or the source phone's msgstore
```

A merge can lose who said what in a group: the campaign's v5 payload held 2,779
incoming group messages with no sender, from a converter that dropped the
iPhone's `ZGROUPMEMBER` and re-keyed the texts. `preflight` reports them as
`message_group_sender_missing`; this option fills them from a store that still
holds the sender — key match first, then a content match that must be
one-to-one (same group, same instant within 1 s, identical text). It never
overwrites a sender, never picks between two candidates, never invents a
contact, and never attributes a message whose reference row another message
here already owns; every case is counted. Measured on a copy of v5 with the
iPhone store: 1,067 of 2,779 filled, 3 left NULL (sender not in v5), and
**1,709 reported as re-keyed duplicates** — the merge holds each of those
messages twice, once under its original iPhone id. No row the phone wrote was
touched. (An earlier version reported 2,742 filled: 1,676 of those fills had
put an author on a duplicate.)

```bash
# then remove the re-keyed copies that reference ties to their originals
python wv.py repair payload.db --drop-rekeyed-duplicates-from ChatStorage.sqlite
```

The reference must be **the store the copies were converted from**. A copy
is deleted only when all of this holds: it is an incoming group message with
no sender and a key, its content (same group, within 1 s, identical text)
matches exactly one reference row, no other copy matches that row, and the
reference does not hold the copy's own key; exactly one incoming message in
the same chat carries that row's id — the original — with the identical text
at the **identical instant, to the millisecond** (a converter writes both
from one source row: true of all 1,603 v5 pairs); and nothing in the store
points at the copy (every `message_row_id` / `*_message_row_id` column,
discovered from the schema, plus `message_quoted.key_id`; a WhatsApp-written
store has no triggers and no foreign keys, so a delete cascades nothing).
Every other copy is kept and counted. Content cannot prove identity: a
message the reference *lacks*, with an identical twin in the same group at
the identical millisecond, would be taken for a copy — which is why the
reference has to be the copies' own origin. The removals are written to
`<payload>.removed-duplicates.json` (never overwritten — `_v2`, `_v3` …) and
fsync'ed after the DELETE and before the commit, so a committed removal
always has its record; a run that fails after writing it renames it to
`*.rolled-back.json` and says so. `wv.py verify --accept-removed` needs every
manifest (§4). Measured on a copy of the repaired v5 payload (2026-11-14):
**1,603 of 1,709 removed**; the 106 kept are iPhone group events whose
original is a bare system stub with no text. Row by row against the input,
the only difference in 310 tables was those 1,603 deleted `message` rows —
exactly the manifest's set, every original still present, 0 dangling pointers
across 225 pointer columns — and the proof closed with the manifest (1,603
accepted, 0 missing) and failed without it (1,603 missing). No genuine row
was touched, and on the phone's own store the option is a no-op.

### 8. Check a backup's integrity seal (keyless)

```bash
python wv.py verify-seal msgstore.db.crypt15 other.crypt15
# 0 = every file sealed correctly | 1 = a seal is wrong | 2 = a file is unreadable
```

The final 16 bytes of a WhatsApp backup are `md5(every preceding byte)`. The
importer hex-compares that digest **before it decrypts anything**, and its `if`
has no `else` — so a wrong seal means no progress indicator ever appears. No key
is needed to check it, worst verdict wins across a batch, and the historical
all-zero seal this project's own encryptors used to write is named as
`ZERO-SEAL` rather than a generic mismatch.

### 9. View

```bash
python wv.py view Reconciled-store.db
python wv.py view msgstore.db.crypt15   # GUI prompts for the key, decrypts in memory
```

---

## Tests and coverage

The coverage-gated surface is every module under `Utility/` plus `wv.py` —
today eight files: `Utility/reconciler.py`, `Utility/acquisition.py`,
`Utility/decryptor.py`, `Utility/removal_manifest.py`, `Utility/sqlite_uri.py`,
`Utility/Utils.py`, `Utility/observer.py`, `wv.py`. Everything else — `main.py`, `View/`,
`Controller/`, `Model/`, `dbs/`, `decryption/`, `libs/` — is **outside** that
gate. The Kivy UI has no automated tests; a few Kivy-free extractions under
`Model/` do, but their coverage is not measured by the gate and is not claimed
here.

Run it yourself — this command is the source of truth, not the table below:

```bash
python -I -X utf8 -m pytest tests/ --cov=Utility --cov=wv --cov-branch --cov-report=term-missing -q
```

`pyproject.toml` sets `[tool.coverage.report] fail_under = 100`, so that command
fails if the gated surface drops below 100% line **and** branch coverage.

**No coverage number is pinned in this document on purpose.** This repository is
under active hardening, so a figure written here goes stale quickly — and a stale
coverage claim is exactly the failure mode this project is trying to stop
repeating. Run the command.

Two cautions that outlive any number:

- **A coverage percentage is not a passing suite.** Coverage counts whatever
  executed, including tests that then failed. Read the `N failed, N passed` line;
  a 100% figure printed above a list of failures is not a pass.
- **Coverage proves a line executed, never that its result was correct.** Even at
  100% it says nothing about the proof-scope limits in
  [docs/architecture.md](docs/architecture.md).

CI **is** configured: `.coverage-thresholds.json` declares the gated surface and
the thresholds, and `.github/workflows/ci.yml` runs lint (`ruff` + `black`),
`bandit`, an escape-hatch grep, the 100% line+branch coverage gate on
ubuntu-latest **and** windows-latest, and `gitleaks` over full history — with a
PyInstaller build job for tags that also runs on pull requests as a shadow
gate. Nothing in it is `continue-on-error`.

**This workflow is not on `origin/main` yet.** It ran on GitHub for the first
time on 2026-12-16, on the branch that carries it and on its pull request, and
every gating job was green on both legs. One green run is no track record:
until each job has been seen to fail once and has reported on ≥3 consecutive
PRs, every one of them stays `NOT-CHECKED` — never green. Details and
the per-job status table: [docs/limitations.md §5.2](docs/limitations.md).

For the record, as the correction to a false claim: on **2026-11-05** at the start
of the hardening pass the gated surface measured **87% combined (88.71% line /
81.44% branch)** — not the "100%, 102 tests green" that had been claimed.

---

## Limitations and known data loss

Full list: **[docs/limitations.md](docs/limitations.md)**. The two that matter
most, because no software can fix them:

- **Messages that expired from WhatsApp's server queue are gone forever.**
  WhatsApp holds undelivered messages server-side for about 30 days. For the
  reference archive this project was built against, messages sent during
  **1–4 October 2026** — while no device was registered on the account — expired
  before any device could collect them. They exist only on other participants'
  phones. No tool in this repository, and no tool anywhere, can recover them.
- **iPhone-era "do-not-backup" media (~4,884 items) is in no backup.** iOS marks
  certain WhatsApp media as excluded from backup; those files were never written
  to any iTunes or iCloud backup and cannot be extracted from one.

A third limit is about the *merged data* rather than about restore: a merged
store can carry defects WhatsApp's own importer swallows silently — duplicate
`jid.raw_string` rows make its `CREATE UNIQUE INDEX` fail, which the importer
catches and logs, leaving a **silently de-indexed** database rather than an
error. `Reconciler.preflight()` detects these, but you have to call it: no
command runs it. The defect classes with their native baselines, the queries, and
— just as important — the **do-not-fix list** of states that are native-normal
are in [docs/restore-reality.md §5a](docs/restore-reality.md).

See also **[docs/restore-reality.md](docs/restore-reality.md)**: pushing a merged
archive back onto a phone **has never been made to work**. The reason is now
measured rather than mysterious, but a measured cause is not a demonstrated fix,
and this project does not pretend otherwise.

---

## Documentation

| Document | What it covers |
|---|---|
| [docs/decryption.md](docs/decryption.md) | Step-by-step: getting a decryptable backup and its key (crypt12/14/15), where Android stores local backups, what the 64-digit E2E key is, and every failure mode with its real cause |
| [docs/restore-reality.md](docs/restore-reality.md) | The honest state of pushing an archive **back** to a phone: the measured container seal and the importer gate that enforces it, the settled hypothesis table, the payload defects an importer swallows silently, and the do-not-fix list. Read before assuming restore works |
| [docs/architecture.md](docs/architecture.md) | Module map, data flow, and precisely what the zero-loss proof and gap report do and do not prove |
| [docs/limitations.md](docs/limitations.md) | Residuals, unrecoverable data, unverified claims, known defects |
| `docs/program/` | Internal program records (plan, decision log, gate verdicts). Historical; not stranger-facing |

---

## Troubleshooting

- **Messages render as empty squares** — font issue. Pick a font that covers your
  script in *advanced settings* on the login screen. For RTL languages see
  upstream [RTL Support #8](https://github.com/absadiki/whatsapp-msgstore-viewer/discussions/8).
- **Ubuntu/Linux: the GUI will not start** — Kivy may need extra system packages;
  see upstream [issue #19](https://github.com/absadiki/whatsapp-msgstore-viewer/issues/19).
- **`error: ... is not a recognised crypt14/crypt15 backup`** — the file is not a
  format the new decryptor handles. crypt12 lands here. See
  [docs/decryption.md](docs/decryption.md).
- **`GCM authentication failed`** — wrong key or a corrupted/truncated file. See
  the failure-mode table in [docs/decryption.md](docs/decryption.md).
- **The viewer opens but chats are empty / it crashes on a chat** — the database
  schema is reverse-engineered and may not match a newer WhatsApp release. The
  schema adapters live in `dbs/`; adding one is a small SQLite exercise (see
  [Contributing](#contributing)).
- **Filing a bug against the CLI** — `wv.py` reports failures as a single
  `error: …` line rather than a traceback, so a mistyped path does not look like a
  crash. Re-run with `WV_TRACEBACK=1` to get the real traceback, and **redact your
  key** before pasting anything.

CLI exit codes: `0` success · `1` operational failure (including `gaps` finding a
gap, which is diff-like and not an error) · `2` bad usage · `130` interrupted
with Ctrl-C.

---

## Contributing

Bug reports, suggestions and patches are welcome — please open an issue first for
anything non-trivial.

To add support for another `msgstore` schema (see `dbs/v1/db.py` as the model):

1. Create a package under `dbs/` named for your schema (e.g. `v2`).
2. Add a `db.py` module inside it.
3. Subclass `AbstractDatabase` from `dbs/abstract_db.py`.
4. The app loads available schemas dynamically at startup.
5. Open a pull request.

If you change behaviour, add a test. If you cannot test something (a real device,
the GUI), say so plainly in the PR instead of claiming coverage you did not
measure.

---

## License

**GNU General Public License, version 3 or later (GPL-3.0-or-later).** See
[LICENSE](./LICENSE).

This project started as a fork of
[absadiki/whatsapp-msgstore-viewer](https://github.com/absadiki/whatsapp-msgstore-viewer)
(GPLv3) and is now a separate repository. It stays GPL-3.0-or-later, and **anything
integrated into it and distributed with it inherits that license** — if you
vendor third-party code here, its license must be GPLv3-compatible, and if you
distribute a build of this project you must offer the corresponding source under
the GPL.

Decryption builds on
[WhatsApp-Crypt14-Crypt15-Decrypter](https://github.com/ElDavoo/WhatsApp-Crypt14-Crypt15-Decrypter)
by [ElDavoo](https://github.com/ElDavoo), vendored under `decryption/dbs/`. See
`credits` for the full attribution list.

---

## Disclaimer

This project is **not affiliated with, endorsed by or certified by WhatsApp LLC or Meta Platforms, Inc.** It is intended for
**personal and educational use on your own data** — reading and reorganising
archives of conversations you are a party to. Decrypting someone else's backup
without their consent is very likely illegal where you live.

It is provided *as is*, without warranty of any kind. The authors, maintainers
and contributors assume no responsibility for errors, omissions, data loss, or
damage resulting from its use. **Always work on copies.** Keep your original
backup files untouched.
