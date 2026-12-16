# Limitations, residuals, and unverified claims

What this project **cannot** do, what is **permanently lost**, and what is merely
**untested**. Those three are different things and are kept separate here.

Keeping this list honest is a deliberate policy: a user who is told a capability
exists when it does not loses more than a user who is told the truth up front.

---

## 1. Permanently unrecoverable data

No software in this repository, and no software anywhere, can recover the
following. These are not bugs and they are not on a roadmap.

### 1.1 Messages that expired from WhatsApp's server queue

WhatsApp holds **undelivered** messages on its servers for about **30 days**. If
no device is registered on an account to collect them, they are deleted
server-side when that window closes.

For the reference archive this project was built against, messages sent during
**1–4 October 2026** — a period when no device was registered on the account —
expired before any device could receive them. They were never delivered to any
phone and therefore appear in **no backup, on no device, and in no archive**.

The only copies that exist are on the **other participants'** phones. Recovering
them would mean asking those people to export the conversation — a social
operation, not a technical one. `wv.py reconcile` can merge such an export if you
obtain one, but nothing can conjure the messages from the account itself.

### 1.2 iPhone-era "do-not-backup" media

iOS lets an app mark files as excluded from device backups, and WhatsApp marks a
large share of received media that way. Those files were **never written into any
iTunes or iCloud backup**, so no backup extractor — this one included — can
produce them.

For the reference archive, the campaign notes record approximately **4,884 such
items** from the iPhone era as missing for this reason. *(This documentation pass
did not independently re-count them; treat the figure as the recorded estimate,
not a measurement made here.)* The corresponding message rows generally survive;
the media bytes do not.

---

## 2. Capabilities that do not exist

| Claim you might expect | Reality |
|---|---|
| "Restore a merged archive to a phone" | **Has never worked.** Key accepted, then the importer stalls forever with no progress percentage on WhatsApp 2.26.42. Root cause measured 2026-11-06 (a 16-byte `md5` integrity seal this project wrote as zeros, enforced by an `if` with no `else` in the app's own code); the resulting fix is **untested on a device**. Still an open problem — see [restore-reality.md](restore-reality.md) |
| "The container seal fix means restore works now" | **No.** A verifying seal is necessary, not sufficient. It buys passage through one gate; everything past that gate is code these files have never executed, and the merged payload carries its own defects ([restore-reality.md §5a](restore-reality.md)). Calibrated: ~75–85% past the gate, ~55–70% to completion — both untested on a device |
| "Supports crypt12" | **Not in the CLI or the new decryptor.** `detect_format()` returns `unknown` and `wv.py decrypt` exits 1. A legacy vendored code path exists for the GUI fall-through and is **untested here** |
| "Re-encrypt from the command line" | There is **no `wv.py encrypt`** (verified 2026-11-13: the CLI registers nine subparsers — `acquire`, `decrypt`, `reconcile`, `gaps`, `verify`, `preflight`, `repair`, `verify-seal`, `view` — and none creates or re-encrypts a container; `acquire` only copies existing backup files). `Decryptor.encrypt_crypt15()` is a library function and a test fixture, not a CLI feature |
| "`reconcile` or `verify` checks the merged payload for defects" | **No — not automatically.** `verify` is a set proof on `(jid, key_id)` identity pairs (§4) and `reconcile` will happily merge a defective payload and report success. A real validator exists — `wv.py preflight` (read-only; `Reconciler.preflight()` in the library), with `blocker`/`defect`/`not-checked` severities, and opt-in `wv.py repair` — but nothing invokes it for you. See [restore-reality.md §5a](restore-reality.md) |
| "Extracts the crypt14 key from your phone" | **No key extractor is shipped.** You must already have the 158-byte key file. Extractors install software on the phone; this project never writes to a device |
| "Downloads your backup from Google Drive / iCloud" | **Not implemented.** You supply a local file. Nothing here talks to the network at all |
| "Pushes media back to the phone" | Not implemented, and out of scope for the same reason as restore |
| "`wv` is on your PATH after install" | No. Only `wmv` (the GUI) has a console-script entry point. The CLI is invoked as `python wv.py …` |

---

## 3. Unverified — may work, has not been measured

These are honest "unknown", not "broken". Nothing in the test suite establishes
them, so do not treat them as guarantees.

- **ADB acquisition against a real device.** Tested against fakes and mocks only.
  No test runs `adb` against a phone. Behaviour on your handset, Android version
  and WhatsApp build has not been measured.
- **iTunes/iOS backup extraction against a real backup.** Tested against synthetic
  manifests only. Encrypted iTunes backups are not handled; pre-iOS 9
  (`Manifest.mbdb`) backups are explicitly rejected.
- **crypt14 variants.** Validated against **one** real 2026 backup plus unit
  fixtures. Other header layouts are handled by a known-offset list and then a
  brute-force search, which may or may not succeed on a given file.
- **The legacy crypt12 path** in the vendored decrypter. No fixture, no test.
- **The Kivy UI itself.** Screens, widgets, rendering and the app object have no
  automated tests and are exercised only by manual use. Statements about on-screen
  GUI behaviour in these docs come from reading the code, not from a passing test.
  *(Partial exception: the GUI's archive-opening decision logic and gap-report
  presentation were extracted into Kivy-free modules under `Model/` that do have
  headless tests. Those modules are outside the coverage gate and their coverage
  is `NOT-CHECKED` here.)*
- **Schema compatibility with future WhatsApp releases.** The `msgstore` schema is
  reverse-engineered. A WhatsApp update can break reading at any time; the
  adapters in `dbs/` are where that gets fixed.
- **Non-Windows platforms.** Development and measurement happened on Windows. The
  gated modules are stdlib-only and should be portable, but "should" is not
  "measured".

---

## 4. Limits of the two guarantees

`wv.py verify` and `wv.py gaps` are real, machine-checked properties — within
bounds that are easy to overread. The full treatment is in
[architecture.md §4–§5](architecture.md#4-guarantee-1--the-zero-loss-proof). The
short version:

- The zero-loss proof is a **set proof on `(jid, key_id)` identity pairs**. It does
  **not** verify message text, timestamps, senders, or media — a row copied with
  mangled content still passes.
- It is a **set**, not a multiset: rows sharing one identity pair collapse to one
  element, so it cannot detect the loss of duplicate `NULL`-`key_id` rows.
- **Orphans are excluded by construction.** A `PASS` means "nothing in scope was
  lost", not "every row in the file was merged". Read `orphans_excluded` too.
- A source with no `message`/`chat`/`jid` tables is **skipped** and still
  contributes to a `PASS` (verified 2026-11-05). `verify` exiting 0 is not by
  itself proof a merge happened. This is a gap in the proof's scope, not a
  feature — see
  [architecture.md §4](architecture.md#4-guarantee-1--the-zero-loss-proof) for the
  one-line way to re-check whether it still holds.
- Gap-report numbers are counts of **distinct `key_id`s**, not of raw rows, and a
  gap is a fact, not a verdict about which side is correct.

---

## 5. Engineering residuals

Open items in the project itself, stated rather than hidden.

### 5.1 Coverage: what the number is and is not worth

Measure it, never quote it:

```bash
python -I -X utf8 -m pytest tests/ --cov=Utility --cov=wv --cov-branch --cov-report=term-missing -q
```

`pyproject.toml` sets `[tool.coverage.report] fail_under = 100`, so that command
fails if the gated surface drops below 100% line **and** branch.

**No current figure is quoted here on purpose.** A number written into a document
is stale the moment the next commit lands, and a stale coverage claim is exactly
the defect this file exists to stop repeating — an earlier draft of this very
section pinned "on 2026-11-05 the gated surface measured 100.00%", which was
already false against a same-day measurement of 94.50% taken while another
module was mid-edit. Run the command and read the number it prints.

Two things that number does **not** mean:

1. **It is not a passing suite.** Coverage is computed from whatever executed,
   including tests that then failed. A 100% figure printed above a list of
   failures is not a pass. Read the `N failed, N passed` line, not the percentage.
2. **It is not correctness.** **Coverage proves a line executed, never that its
   result was right.** Everything in §4 — field fidelity, multiset loss, vacuous
   proofs — is invisible to coverage at any percentage.

Historical note, kept because it is the reason these documents are written this
way: a claim of "100% coverage, 102 tests green" was made earlier in this
project's history and was **false** — the measured figure was 87% combined
(88.71% line / 81.44% branch).

### 5.2 CI: what exists, and what its runs have shown

`.github/workflows/ci.yml` and `.coverage-thresholds.json` both exist.
`.coverage-thresholds.json` is the declarative SSOT (gated file list, the three
`100` thresholds, the verbatim enforcement command); `ci.yml` carries seven jobs:

| job | gates on | status |
|---|---|---|
| `lint` | `ruff` + `black --check` on `Utility` + `wv.py` | green on GitHub, 16.12.2026 |
| `security` | `bandit --severity-level medium` | green on GitHub, 16.12.2026 |
| `no-coverage-escape-hatches` | greps for `pragma: no cover`, skip/skipif/xfail/`importorskip`, `--no-cov`, unjustified `# nosec`, competing coverage configs | green on GitHub, 16.12.2026 |
| `coverage-gate` | the enforcement command, 100% line+branch, on **ubuntu-latest and windows-latest** | green on GitHub on both legs, 16.12.2026 |
| `secret-scan` | `gitleaks` over **full history** (`fetch-depth: 0`) | green on GitHub, 16.12.2026 |
| `ci-ok` | passes only when every job above has passed | green on GitHub, 16.12.2026 |
| `build-exe` | PyInstaller + exe smoke | **tags only** (`refs/tags/v*`); on pull requests it runs as a shadow gate outside `ci-ok` — **cancelled at its 45-minute limit on 16.12.2026** |

The file has no `continue-on-error`, no `|| true`, and one declared
non-blocking step (`ruff --exit-zero` on the legacy Kivy GUI, named "report
only, not a gate" and scoped to paths no gate covers, so it cannot mask a
gated-surface finding).

**The honest caveat: it has run on GitHub once, and never on a merged change.**
`origin/main` does not yet contain this workflow. On 16.12.2026 it ran on the
branch that carries it (runs 49723219081 and 49724918245) and on the merge
commit of its pull request (run 49725050287): `lint`, `security`,
`no-coverage-escape-hatches`, `secret-scan` and both legs of `coverage-gate`
were green each time. By the project's own assurance floor — a gate counts only
once it has been **seen to fail at least once** and has reported on **≥3
consecutive PRs** — the jobs stay `NOT-CHECKED`: nothing in them has been seen
to fail on GitHub yet.

Before that first run, what had been done was a local rehearsal, which is
weaker than a CI run but much stronger than reading the YAML. In a **fresh
CPython 3.12.10 virtualenv built from `requirements-dev.txt` alone** (the same
interpreter and the same install line CI uses), on windows:

- `ruff`, `black --check`, `bandit --severity-level medium` — all pass;
- the escape-hatch greps and the threshold-agreement check — both pass;
- the verbatim `enforcement.command` — **865 passed, 1268 statements / 0
  missed, 452 branches / 0 partial, 100.00%, exit 0**;
- and the coverage gate was **shown to fail**: injecting one uncovered
  3-statement function dropped it to 99.71% and exited 1 *while all 865 tests
  still passed* — which is the exact distinction the gate exists to enforce.

That rehearsal is also how two real CI-breakers were found and fixed:
`requirements-dev.txt` was missing `javaobj-py3` and `protobuf`, which
`tests/test_archive_session.py` reaches through the real vendored decrypter. On
a developer box the system interpreter happens to have both, so the suite was
green there; in a clean venv it failed with `ModuleNotFoundError: No module
named 'javaobj'`. The coverage-gate job would have gone red on both matrix legs
on the first push — at 100.00% coverage, with 864 of 865 tests passing.

Still not shown on GitHub: any failure of the six gates above, and the tag-only
path of **`build-exe`** (the upload of a release exe). The pull-request shadow
build of that job ran for the first time on 16.12.2026 and did not finish: it
was cancelled at its 45-minute limit, and the last output before that was
Kivy's graphics probe failing over and over (OpenGL version 1.1, "GDI Generic"
— the hosted Windows runner has no usable OpenGL for PyInstaller's analysis).
Until that is solved, a build of the exe on GitHub cannot be counted on; the
installed app was built on a developer machine. The **ubuntu-latest** leg, by
contrast, ran the same day and reported — see §5.5.

Treat any gate that was not run as `NOT-CHECKED` — never as a pass. A
budget-aborted or skipped check is not green.

### 5.3 Packaging

Three defects were recorded here and have since been **fixed and verified**:

- `requires-python` claimed `>=3.8`. It is now `>=3.11`, which is the real floor:
  `dbs/abstract_db.py` opens the in-memory store with
  `sqlite3.Connection.deserialize`, added in CPython 3.11. `[tool.black]
  target-version` was moved from `py38` to `py311` to match.
- `[tool.setuptools] packages = ["dbs"]` declared only the top-level `dbs`
  package, while `[project.scripts]` points `wmv` at the top-level `main`
  module — so a **non-editable** `pip install .` shipped neither `main.py` nor
  `wv.py` nor `Utility/`, *and* omitted `dbs.v1` / `dbs.v2` / `dbs.v3`. Replaced
  with `[tool.setuptools.packages.find]` plus an explicit
  `py-modules = ["main", "wv", "version"]`. **Verified by building the wheel and
  reading its manifest**, not by reading the config: all 18 checked entry points
  are present and nothing from `tests/`, `docs/`, `scripts/` or `wmv-venv/`
  leaked in.
- `requirements.txt` listed `multitasking` twice (once pinned, once unpinned on a
  final line with no trailing newline). The duplicate is removed.

Remaining known rough edge: `python -m build` emits a setuptools deprecation
warning about the `license` metadata style inherited from upstream. It is a
warning, not an error, and no gate depends on the wheel.

### 5.4 Known defects in the legacy GUI

Tracked in `docs/program/PLAN.md`; listed here so a reader of the user-facing docs
is not surprised. All are in the untested, un-gated GUI layer:

- Call-log lookup uses the wrong key, so call logs can come back empty.
- A decrypt-failure handler calls `os.remove()` on a path that may never have been
  created, turning one error into a second, more confusing one.
- SQL is built by f-string interpolation in at least one place.
- An emoji/font helper is duplicated by copy-paste.
- Some protobuf imports in the legacy decrypt path are not package-qualified.

### 5.5 Platform and interpreter parity

| leg | status |
|---|---|
| Windows / CPython 3.14.6 | suite green, gated surface 100.00% (measured) |
| Windows / CPython 3.12.10, fresh venv from `requirements-dev.txt` | suite green, gated surface 100.00% (measured - this is the CI interpreter) |
| ubuntu-latest / CPython 3.12.16 (GitHub Actions) | suite green, gated surface 100.00% (measured - three runs on 16.12.2026) |

Until 16.12.2026 the Linux leg had never been run against current code. It is
a real gate in `ci.yml` and it must not be deleted if it goes red - it has
already earned its place once: an earlier Linux run, on older code, found two
genuine portability defects that the Windows leg structurally cannot see, both
in `tests/test_acquisition.py::TestItunesRoots`. The cause was expectations
written as single backslash string literals, e.g.
`Path(r"C:\\Users\\u\\AppData\\Roaming\\Apple Computer\\MobileSync\\Backup")`, which is four path
components on Windows but **one** on Linux, where a backslash is an ordinary
filename character. Because `_mobilesync_roots` takes `platform` as a
parameter instead of reading `sys.platform`, those win32 cells execute on
every OS. Those expectations are now built by joining components, so they are
platform-independent. The leg confirmed that on 16.12.2026: **1,306 passed,
2,246 statements and 774 branches at 100.00 %**, on `ubuntu-latest` with
CPython 3.12.16, on the branch (runs 49723219081 and 49724918245) and on the
merge commit of pull request 11 (run 49725050287), the latter with the
dependency versions `main` ships. That confirms the fix and nothing more: the
win32 cells still execute on every OS, so the leg stays, and it has not yet
been seen to fail on this code.

There is no Python-version matrix: CI pins a single 3.12, the interpreter
`.coverage-thresholds.json` declares for the gate. That is a choice, not a
constraint of the crypto package: `pycryptodomex==3.24.2` (the version
`requirements.txt` ships, and therefore the one a decryption tool must be
gated against) publishes one stable-ABI wheel per platform (`cp37-abi3`),
which installs on CPython 3.12, 3.13 and 3.14 alike (PyPI's file list, read
16.12.2026). Consequence: regressions specific to 3.13/3.14 are not
caught by CI even though development happens on 3.14.

### 5.6 Documentation scope

These documents describe the **CLI and the library modules** accurately, from
reading the current code and running the commands shown. Statements about the
**GUI** are read from source rather than verified by test, and statements about
**devices** come from a single documented campaign rather than from a test matrix.
Where that is the case, the text says so — if you find a sentence that does not,
that is a documentation bug worth reporting.

### 5.7 Merged-payload defects (measured 2026-11-06)

A merged store can be `verify`-PASS and still be degraded, because the proof
compares identity pairs and nothing else (§4). These were measured by running one
SQL query each against a phone-written store (603,486 messages) and against
merged stores built by this tooling. The native column is what makes them
defects:

| Defect | Native | Merged | Consequence |
|---|---|---|---|
| Duplicate `jid.raw_string` groups | 0 | 48 (137 in an earlier lineage) | WhatsApp's `CREATE UNIQUE INDEX … ON jid (raw_string)` fails; the importer **catches and logs** it, leaving a silently de-indexed database |
| `message_media` rows on message types that never carry media | 0 | 4,531 | Rows no native store has |
| `status=1 AND from_me=0` | 0 of 603,486 | 3,348 | A transient *outbound* state on inbound rows |
| `jid.server='lid.status'` | 0 (11 distinct servers) | 15 (12) | Outside the native vocabulary |
| `message.sort_id=0` | 1 (a sentinel every native file has) | 1 after the scrub; 4,503 un-scrubbed | Ordering poison |
| `receipt_server_timestamp IS NULL` | 0 of 603,486 (native sentinel is **-1**) | 11,749 | NULL where the writer uses a sentinel |

Two things to carry away rather than the numbers:

1. **Silence is the failure mode.** None of these makes an import fail loudly.
   The duplicate-`jid` case in particular ends in a working-looking store whose
   uniqueness invariant is gone.
2. **There is a do-not-fix list, and it matters as much as the defect list.**
   12,233 orphan messages, 7,704 `_id` gap groups, 4,996 `sort_id`-vs-timestamp
   inversions, 88,684 zero `received_timestamp`s, 93.8% NULL
   `last_message_sort_id`, `message_details` present for 396,795 rows, and
   417,849 of 431,199 `jid` rows with no `jid_map` entry are all
   **native-normal** — a phone-written store has them in the same shapes.
   Flagging them would train a user to ignore the validator that matters.
   Attribution, held to the same standard as
   [restore-reality.md §5a](restore-reality.md): the `jid_map` and
   `message_details` figures were re-measured read-only on
   `msgstore-v5-native-base.db` on 2026-11-06; the orphan and zero-receipt
   counts were measured identical on both sides; the gap-group, inversion and
   `last_message_sort_id` figures are **relayed from the campaign's
   measurement log and not re-measured here**. Percentages are omitted on
   purpose — the same `message_details` numerator reads as 64.5% or 65.7%
   depending on whether the denominator is this store's 615,235 rows or the
   native 603,486, and an unlabelled percentage is what made those two look
   like a contradiction.

Full treatment, with the queries and the measured native baselines:
[restore-reality.md §5a](restore-reality.md).

**Detectable, not gated.** `wv.py preflight` checks all of the above (and
`wv.py repair` can fix most of them), but nothing invokes it for you:
`reconcile` does not run it, and a merge of a defective payload still reports
success. Treat a store as
`NOT-CHECKED` until you have run it yourself —
[restore-reality.md §5a](restore-reality.md) has the call and the severity model.

---

## 6. Reporting something from this list

If you can falsify an entry here — especially one in §3 — that is valuable.
Please include:

- what you ran, verbatim;
- what you measured, including negative results;
- versions: WhatsApp build, Android/iOS version, Python version, OS;
- for a CLI failure, the traceback from re-running with **`WV_TRACEBACK=1`**
  (the default output is a single `error: …` line, which is rarely enough);
- **never** a real encryption key, phone number, or message content. Redact, and
  use obviously-fake placeholders.
