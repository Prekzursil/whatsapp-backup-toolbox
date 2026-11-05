# WhatsApp Archive Viewer

Free, open-source, cross-platform tool to **acquire, decrypt, reconcile and read**
WhatsApp message archives (`msgstore.db`) from **more than one phone**, merge them
into a single canonical store with a machine-checkable zero-loss proof, and report
exactly which messages are missing from where.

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
| **Push a merged archive back onto a phone** | **Does not work. Open problem.** | The key is accepted; WhatsApp 2.26.42's importer then silently loops forever. Read [docs/restore-reality.md](docs/restore-reality.md) before you plan anything around this |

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
git clone https://github.com/Prekzursil/whatsapp-msgstore-viewer
cd whatsapp-msgstore-viewer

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

Six subcommands. Run `python wv.py <command> --help` for the full options of each.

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

### 5. Report gaps between a phone and the archive

```bash
python wv.py gaps Reconciled-store.db live-phone.db
# exit 0 = the two stores cover each other
# exit 1 = gaps exist (diff-like exit code, not an error)
```

Prints one line per diverging chat with counts for *only on phone* / *only in
archive* and the cause.

### 6. View

```bash
python wv.py view Reconciled-store.db
python wv.py view msgstore.db.crypt15   # GUI prompts for the key, decrypts in memory
```

---

## Tests and coverage

The coverage-gated surface is exactly these six files: `Utility/reconciler.py`,
`Utility/acquisition.py`, `Utility/decryptor.py`, `Utility/Utils.py`,
`Utility/observer.py`, `wv.py`. Everything else — `main.py`, `View/`,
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
tag-only PyInstaller build job. Nothing in it is `continue-on-error`.

**But none of those jobs has ever executed**, because this workflow is not yet on
`origin/main`. Until each has been seen to fail once and has reported on ≥3
consecutive PRs, every one of them is `NOT-CHECKED` — never green. Details and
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

See also **[docs/restore-reality.md](docs/restore-reality.md)**: pushing a merged
archive back onto a phone **does not work**, and this project does not pretend
otherwise.

---

## Documentation

| Document | What it covers |
|---|---|
| [docs/decryption.md](docs/decryption.md) | Step-by-step: getting a decryptable backup and its key (crypt12/14/15), where Android stores local backups, what the 64-digit E2E key is, and every failure mode with its real cause |
| [docs/restore-reality.md](docs/restore-reality.md) | The honest state of pushing an archive **back** to a phone. Read before assuming restore works |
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

This repository is a **fork** of
[absadiki/whatsapp-msgstore-viewer](https://github.com/absadiki/whatsapp-msgstore-viewer),
which is GPLv3. The fork therefore stays GPL-3.0-or-later, and **anything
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

This project is **not endorsed or certified by WhatsApp Inc.** It is intended for
**personal and educational use on your own data** — reading and reorganising
archives of conversations you are a party to. Decrypting someone else's backup
without their consent is very likely illegal where you live.

It is provided *as is*, without warranty of any kind. The authors, maintainers
and contributors assume no responsibility for errors, omissions, data loss, or
damage resulting from its use. **Always work on copies.** Keep your original
backup files untouched.
