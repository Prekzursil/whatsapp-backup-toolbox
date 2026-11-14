# Restore reality: pushing an archive back to a phone

> ## The one thing to know
>
> **No merged or edited archive from this tool has ever been restored onto a
> phone.** Nine attempts over 13.5 hours of wall time reached the same state: the
> key is accepted, the import starts, no progress percentage ever appears, and it
> never finishes.
>
> As of **2026-11-06** the *cause* of that state is measured rather than guessed
> — and it is embarrassingly small (§3a). The *fix* is **not** demonstrated. A
> file built the newly-understood way has never been staged to a device, so
> nothing here licenses the sentence "restore works now". Do not build a plan, a
> migration, or an expectation on it.
>
> This repository still ships **no restore path** and still never writes to a
> device (§6).

If you are here because you want your merged history on your phone: read
[§7 What to do instead](#7-what-to-do-instead). The rest of this document exists
so that nobody has to rediscover the dead end — or re-litigate the parts of it
that have since been settled by measurement.

---

## 1. What "restore" means here

WhatsApp's restore flow, after you reinstall and verify your number, looks for a
backup file in local storage (or Google Drive), asks for the end-to-end key if
the backup is encrypted, and then imports the message store into the app's
private database.

There are **three** gates in that flow, and they fail independently. All nine
staged attempts got past the first and none got past the second:

| Gate | What it checks | Status for the nine files that were staged |
|---|---|---|
| **Key validation** | Can the app derive a key and parse the header? | **Passed** |
| **Container integrity** | Do the file's final 16 bytes equal `md5()` of everything before them? | **Failed, all nine** — measured, and it is a hard gate (§3a) |
| **Import** | Will the app ingest the decrypted store and finish? | **Never reached.** Everything past the integrity gate is code those files never executed |

Almost all public writing on this subject only ever reached gate 1 and concluded
"it works". It does not. Getting the key accepted is the easy third.

A file written *today* can pass gate 2 — that is what changed on 2026-11-06
(§3a). Nothing has yet been observed passing gate 3.

---

## 2. What is measured

Each of these is an **observation**, from a real restore campaign (21 October –
5 November 2026) against WhatsApp Android build **2.26.42**, plus a read-only
analysis of build **2.26.42.74**'s own code on 6 November 2026.

### Fact 1 — A backup WhatsApp itself produced restores fine

Staging an untouched backup file that a WhatsApp install had generated on its own
restored normally and completely: visible percentage progress, hundreds of
megabytes written in about ninety seconds, "restore complete", full history in
the app. Repeated and confirmed.

This is the control case. It establishes that the device, the account, the key
entry, the file staging location and the overall procedure were all correct.

### Fact 2 — Every file that was staged got its key accepted and then stalled, silently

Every synthetic candidate reached:

- key accepted — the app moves past the key screen and says it is restoring
  messages;
- then: **no progress percentage ever appears**, disk writes trickle at kilobytes
  per minute instead of megabytes per second, CPU burns, and the operation never
  completes.

In the longest observation this state was left running for **13.5 hours**. In ten
of those hours it wrote about **6 MB** total and consumed roughly 190
CPU-minutes. The control case (Fact 1) finished in 90 seconds. It is not slow —
it is stuck.

The loop reproduced on **every** synthetic candidate tried, including one built on
the phone's **own native schema** with only merged rows added.

### Fact 3 — The cause is a 16-byte checksum our own writer filled with zeros

**Superseded framing, recorded so it is not repeated:** this document previously
concluded that "build 2.26.42 has an undocumented importer gate that
distinguishes files the WhatsApp app produced from files anything else produced".
That conclusion is now **withdrawn**. It was an inference from nine failures, and
it was wrong in the way that matters: there is a gate, but it does not inspect
provenance at all. It computes a checksum — one this project's encryptors never
computed (§3a).

### Fact 4 — Therefore this is still unsolved, for a smaller reason than it looked

**No one has demonstrated a synthetic-archive restore on this build.** This
repository does not claim to, and no part of its code path is advertised as doing
so. What changed on 2026-11-06 is the size of the remaining unknown, not the
status of the capability.

---

## 3. What a well-formed container actually requires

Re-encrypting a plaintext store into a crypt15 file needs four things beyond
correct AES-256-GCM. The first is the one nine attempts missed.

1. **The final 16 bytes must be `md5()` of every preceding byte** — computed from
   the finished file, never copied from a donor. This is the blocker. See §3a.
2. **The header is a varint-length-delimited protobuf** (this tool copies one
   from a source file and replaces only the 16-byte IV slot). There is **no magic
   137- or 196-byte length to hit**: the importer parses it with
   `GeneratedMessageLite.parseDelimitedFrom`, and the IV is a protobuf field, not
   a file offset. (Measured: grepping the six backup classes in the APK for
   `137` / `196` / `0x89` returns zero hits.)
3. **If the header carries a `jidSuffix` field it must match the phone's own
   account**, which is why an own-account donor header passes and a borrowed one
   would not.
4. **Nothing else in the header is a gate.** `appVersion_` and `cleanedDb_` are
   read *after* the integrity-check-success log — one into a `SharedPreferences`
   key, one into a telemetry field. A stale `appVersion_` from an older writer
   build is measured harmless.

### Two requirements that were never requirements

> **CORRECTED 2026-11-06.** Direct measurement of genuine app-written backups,
> and of the app's own code, refuted both halves of the "acceptance recipe" this
> document used to carry.

1. ~~**zlib compression level 1** — the stream must begin `78 01`; levels 6/9
   (`78 9C`, `78 DA`) cause the app to reject the key.~~ **REFUTED, with the
   mechanism.** WhatsApp's own writer chooses the level *by file size*:

   ```java
   // X/AbstractC3101HAh.java:302 (decompiled 2.26.42.74)
   new DeflaterOutputStream(..., new Deflater(length / 1048576 >= <threshold> ? 1 : 9, false));
   ```

   So the app emits level 1 (`78 01`) on a large backup and level 9 (`78 da`) on
   a small one — which is exactly what the local corpus shows (a 288 MB
   app-written file is `78 01`, a 4.5 MB app-written file is `78 da`). The
   importer inflates with a bare `InflaterInputStream`, and `FLEVEL` is
   informational only (RFC 1950 §2.2). Level cannot be what the app validates.

   What then caused the **key rejections** on attempt 6? Honest answer:
   **unknown.** It was not the zlib level, and it was probably not the seal
   either — a wrong seal is measured to produce a *silent stall after* the key is
   accepted (attempts 4, 7 and 8 all had wrong seals and all had their key
   accepted). So one earlier defect in those specific candidates is still
   unaccounted for. Do not let this table's tidiness hide that.
2. ~~**The original file's 16-byte trailer**, preserved verbatim.~~ **WRONG
   PROCEDURE.** Those 16 bytes are a checksum *of the file's own contents*, so a
   donor's trailer is valid only if the payload is byte-identical to that donor's.
   Stapling it onto a modified payload produces an invalid file — and the local
   corpus contains four files that prove it (§3a).

---

## 3a. The container seal (measured 2026-11-06)

**The final 16 bytes of a WhatsApp backup are `md5()` of every preceding byte**,
i.e. of the varint length prefix + the BackupPrefix protobuf + the GCM ciphertext
+ the 16-byte GCM tag. That is a keyless property — no backup key is needed to
check it or to compute it:

```bash
# These two values are equal for every file WhatsApp wrote.
head -c $(( $(stat -c %s FILE) - 16 )) FILE | md5sum      # computed
tail -c 16 FILE | xxd -p                                   # stored
```

### It is verified by the local importer, and the gate has no `else`

From the app's own decompiled code (build 2.26.42.74, pulled read-only from the
owner's own handset):

```java
// X/AbstractC3101HAh.A02() — the check
MessageDigest messageDigest = MessageDigest.getInstance("MD5");          // :48
String strA05 = FXU.A05(file, messageDigest, file.length() - 16);        // :52
...
if (strA05.equals(strA07)) { ... }                                       // :99
//   strA07 = hex of the final 16 bytes; result code 1 = pass, 2 = mismatch
//   (other codes: 4 = jid-suffix mismatch, 5 = protobuf prefix unparseable)

// X/AbstractC3101HAh.A03() — the gate, encrypted branch
h4wA02 = abstractC0882G7s.A02();                                         // :156
if (h4wA02.A00 == 1) {                                                   // :157
    Log.i("BackupFile/restoreSingleFileBackup/file-integrity-check/success");
    ...
    inflaterInputStream = new InflaterInputStream(...);                  // :177
    while (true) { ... interfaceC5544ICm.CL3(i, i2, atomicLong.get(), length); }  // :196
}
// ← no else. Execution falls to close / close / return.                 // :234-236
```

Three consequences, all of them measured rather than reasoned:

1. **A wrong seal means nothing is ever decrypted.** The `Cipher`, the
   `InflaterInputStream` and the copy loop all live inside that `if`.
2. **A wrong seal means no percentage can ever appear.** The encrypted path's
   only progress callback (`CL3`, line 196) is inside the same block. Before the
   gate the screen is an indeterminate bar reading "Restoring messages…" with no
   number — which is exactly the screen that was watched for 13.5 hours. (The
   unencrypted branch of `A03` has its own callback and no integrity gate at all;
   it is not the path a crypt15 file takes.)
3. **A wrong seal is compatible with the key being accepted**, because the two
   are checked by different code in different places. That is why nine attempts
   read as "format accepted, import broken".

The local digest and the Drive digest are **different functions**: local is
`FXU.A05(file, md5, file.length() - 16)`; the Drive upload checksum is
`FXU.A05(file, md5, file.length())` over the **whole** file. The earlier reading
"md5 is a Google-Drive-only concern" is **refuted**.

### The corpus

Measured on 2026-11-06 over all 24 crypt14/crypt15 containers in the project's
local corpus, keylessly (`md5(file[:-16])` vs `file[-16:]`):

| Files | Seal verifies |
|---|---|
| App-written backups — 6 crypt14 + 5 crypt15, across several writer builds | **11 / 11 verify** |
| Containers this project's encryptors wrote | **0 / 12 verify** |

The 12 failures split into exactly the two predicted shapes: **8** store 16 zero
bytes (the encryptors' default), and **4** store a *donor's* trailer that does not
match their own modified payload — the stapled-trailer "recipe" caught in the
act. It holds on a crypt14 file with a 196-byte header and on a file the current
key cannot decrypt, confirming the field sits outside the encryption entirely.

A thirteenth project-written container, built on 2026-11-06 by a sealed builder
that computes the digest, **does verify** — so the seal is reproducible in
practice, not just in theory. That file has never been staged to a phone.

### What the reproduction experiment does and does not prove

Taking a genuine backup, decrypting it to its compressed stream, then
re-encrypting *that same stream* under the file's own IV and header reproduces
the ciphertext, the GCM tag **and** the final 16 bytes, giving
`sha256(rebuilt) == sha256(original)` on both controls (a 4.5 MB file and the
288 MB file written by build 2.26.42.74 itself).

**This document previously over-read that result as "the container writer was
always correct". That claim is withdrawn.** Two of its three legs are
tautological: AES-GCM is CTR-mode underneath, so encrypting a decryption is the
identity for *any* key and IV, and the experiment *copies* the donor header
rather than rebuilding it. Corrupting the IV, the first file byte, or the first
ciphertext byte still reported "identical". What the experiment does establish:

1. **No AAD is used.** The GCM tag reproduces with no associated data; feeding
   the header in as AAD would change it. The tag sits at `file[-32:-16]`, the
   seal at `file[-16:]`, and the footer is excluded from the cipher input by a
   bounded stream that returns `-1` past `length - 16`.
2. **The seal formula is the right formula**, corroborated independently by the
   11/11 corpus result above.

### Why nine attempts never caught it

The merge tooling appended **16 zero bytes** instead of a checksum. The only
verification in place was a decrypt round-trip, and that decryptor treats the
tail as a 32-byte footer, slicing the GCM tag from `[-32:-16]` — it **never reads
the final 16 bytes at all**. The check was structurally blind to the single field
that was wrong, which is why the defect survived nine attempts and a passing
round-trip test.

The lesson generalises: **a round-trip through your own reader cannot detect a
field your own reader ignores.** Validate against the foreign producer's output,
not against yourself.

### Status of this repository's own writer

For most of this project's history `Decryptor.encrypt_crypt15()` appended **16
zero bytes** and its docstring described preserving a donor's trailer — the same
mistake the campaign's own encryptors made, which is why none of the 12
project-written containers in the corpus above is well-formed.

Measured in the working tree on **2026-11-06**, that is no longer what it does:
the final 16 bytes are computed, an all-zero trailer passed in explicitly is
**refused** with an explanatory error, and building a deliberately-broken file
for negative testing requires an explicit `allow_broken_seal=True`. The module
also exposes `compute_seal()` and `verify_seal()`, both keyless.

Do not take that on trust. The whole point of this section is that a writer's own
round-trip could not see the defect, so check the bytes:

```bash
python -I -X utf8 -c "import sys, hashlib; sys.path.insert(0,'.'); \
from Utility.decryptor import Decryptor; \
out = Decryptor().encrypt_crypt15(b'x'*64, '00'*32); \
print('stored  =', out[-16:].hex()); \
print('correct =', hashlib.md5(out[:-16]).hexdigest())"
# The two lines must match.  16 zeros, or any mismatch, means the output is an
# INVALID container that WhatsApp's importer will reject before decrypting it.
```

A verifying seal is **necessary, not sufficient**: it buys passage through one
`if`, and nothing more (§9). It does not make a merged archive restorable, and it
does not touch the payload defects in §5a.

---

## 3b. Hypothesis status — settled, so it is not re-litigated

Nine attempts generated a lot of theories. These are their measured dispositions
as of 2026-11-06. A line marked ELIMINATED or REFUTED should not be retried
without new evidence that overturns the measurement named beside it.

| Hypothesis | Status | How it was settled |
|---|---|---|
| The final 16 bytes are a computed `md5` the importer checks | **CONFIRMED** | 11/11 app-written files verify, 0/12 ours; the check and the `if` with no `else` read out of the app's own code (§3a) |
| "zlib level 1 (`78 01`) is required" | **ELIMINATED** | The app's own writer picks level by file size (`AbstractC3101HAh:302`); it emits both `78 01` and `78 da`; `FLEVEL` is informational |
| Chunked / segmented ciphertext | **ELIMINATED** | The importer wraps one bounded stream in one `InflaterInputStream`; no segmenting exists in the path |
| A ZIP / multi-file fallback on mismatch | **ELIMINATED** | The gate returns before any stream is wrapped, and msgstore uses `InflaterInputStream`, never `ZipInputStream` |
| "The md5 is a Google-Drive-only checksum" | **REFUTED** | The local importer has its own md5 over `length - 16`; Drive's is over the whole file. Two different digests |
| A hardcoded 137- or 196-byte header length | **ELIMINATED** | Varint-delimited protobuf parse; zero hits for those constants in the backup classes |
| "An importer gate on file provenance" | **SUPERSEDED** | It is a checksum, not a provenance test. See Fact 3 |
| Duplicate `jid.raw_string` rows cause the loop | **ELIMINATED as the cause, CONFIRMED as a real defect** | The `CREATE UNIQUE INDEX` failure is caught per index and logged; the result is a silently **de-indexed** database, not a hang — and it is all downstream of a gate our files never passed (§5a) |
| A zero progress denominator throwing | **REFUTED** | Float division; a zero denominator yields NaN/Inf, never an exception |
| In-process retry burning ~190 CPU-minutes | **REFUTED quantitatively** | The restore path does exactly 2 attempts per file, 1 MD5 pass each — ~2,600× short of the observed CPU |
| What *does* explain a silent never-ending spinner | **MEASURED CANDIDATE** | The `A0M` latch in `AbstractC0958GAr.A0j()`: for a failure code in `{0,3,4,5,6}` it runs `if (A0M.getAndSet(true)) { Log("…aborting this attempt"); return; }` at :60-63 — and that `return` precedes both `A5V()` (:89) and `h2y2.A01(result)` (:91), the only writer of the user-visible error stage. So a second failed attempt produces no dialog, no toast, no state change: an indeterminate spinner forever |
| What burns the ~190 CPU-minutes | **UNEXPLAINED** | Nothing in the restore path accounts for the magnitude. Probably a process outside it. One `logcat` of a failing attempt would close this |
| Why attempt 6's candidates had their **key rejected** | **UNEXPLAINED** | Not the zlib level; and a wrong seal is measured to stall after key acceptance, not to reject it. Some other defect in those files. See §4 row 6 |

Note the honest shape of this table: the seal explains the key being accepted,
the absent percentage, the never-finishing import and the absence of an error
dialog. It does **not** explain the CPU burn or the kilobyte-per-minute writes. A
wrong seal predicts a *fast, quiet* failure; what was watched was a *slow, quiet*
one. A second independent defect may exist. That gap is live.

---

## 4. What was tried

The full chronology, so that no one repeats it. The "why" column is written with
the benefit of §3a — at the time, none of it was known.

| # | Approach | Outcome | Known now |
|---|---|---|---|
| 1 | Plain restore of a merged archive, first attempt | No restore prompt at all — the app's storage permissions were off | Fixed; never a format problem |
| 2 | Automated registration drive | Succeeded, but revealed that number fields on some OEM registration screens silently drop programmatic input (`input text`, key events, alternative IMEs) — physical typing required | Unrelated to the file |
| 3 | Manual key entry by hand into the 16-box key screen | Garbled across the boxes; "incorrect key" twice | A transcription problem, not a format one |
| 4 | Scripted key entry (type into box 0, dump-verify all 16 boxes, then confirm) | **Key accepted.** Import then ran 13.5 h without completing | Seal was 16 zero bytes → integrity gate failed → nothing decrypted, no percentage |
| 5 | **Control:** staged a backup the app had itself produced | **Restored perfectly** (~243 MB in ~90 s) | Its seal verified; it took the `if` |
| 6 | Earlier merged candidates re-tried on the newer build | **Key rejected** on 2.26.42 | **Still unexplained.** Not the zlib level, and a wrong seal is measured to stall *after* the key is accepted — so these candidates carried some other defect. An open thread, not a closed one |
| 7 | "Acceptance recipe" applied (zlib level 1 + a donor's 16-byte trailer) | **Key accepted again** — importer looped identically | The donor trailer did not match the modified payload, so the seal was still wrong. Four such files are in the corpus and all 4 fail the keyless check |
| 8 | Archive rebuilt on the phone's **own native schema**, merged rows added | Key accepted; **loops identically** | Also sealed with zeros. This attempt eliminated "schema mismatch" but could not see the container defect |
| 9 | Fallback: staged the phone's own app-made backup, accepted the data gap | Restored; phone working. See §7 | The outcome the project is built around |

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

The missing percentage is now a *diagnostic*, not a mystery: the only progress
callback on the encrypted path sits behind the integrity gate (§3a), so "no
number at all" is the signature of a container the app rejected. A restore that
shows a number has, by construction, passed the seal check.

One `logcat` filtered on `MessageStoreBackupUtils|BackupFooter|restore>` during a
failing attempt would distinguish a seal failure from a jid-suffix mismatch and
show whether the `A0M` latch fired. That has not been captured yet.

(These are read-only `adb shell` observations. Nothing in this repository writes
to a device.)

---

## 5a. Payload reliability — what a correct container does not fix

Everything in this section is **downstream of the integrity gate**, so none of it
caused the loop. All of it matters the moment a container is well-formed, because
these defects do not announce themselves: WhatsApp's importer swallows them and
carries on.

### Why a duplicate `jid.raw_string` fails silently

WhatsApp's restore engine rebuilds its indexes after ingest. The only
`raw_string` index DDL in the entire APK is **unique** — read verbatim out of
`classes.dex`'s own string table:

```sql
CREATE UNIQUE INDEX IF NOT EXISTS jid_raw_string_index
        ON jid (raw_string)
```

There is no table-level `UNIQUE` and no `sqlite_autoindex_*` on that column, so
uniqueness rests on that one index. When a payload carries duplicate
`raw_string` values the `CREATE` raises `SQLiteConstraintException` — and the
importer **catches it per index and logs it**. The restore continues. You get a
database that is *silently de-indexed* on its busiest lookup column, flagged only
by an internal `MessagesDBHelper_RestoredIndexesPending=1` preference that the
app retries on a later database open. No error, no dialog, no row loss — just a
store that is subtly slower and whose uniqueness invariant no longer holds.

This is the kind of defect worth understanding before a restore rather than after:
it is invisible from the UI and it is not what a failure looks like.

### The pre-flight validator

`Reconciler.preflight()` runs the checks listed below against a target store and
returns a `PreflightReport`; `python wv.py preflight <store>` runs it from the
CLI. It is **opt-in**: nothing calls it for you — not `reconcile`, not `verify`.

```python
from Utility.reconciler import Reconciler

rec = Reconciler("your-store.db", read_only=True)   # ?mode=ro: creates nothing
report = rec.preflight()
print(report.restorable, report.blockers, report.defects, report.not_checked)
rec.close()
```

> **Caution, measured 2026-11-06: the *default* constructor writes.**
> `Reconciler(path)` creates its merge indexes on the target, so the file's bytes
> change even if you only intended to inspect it — verified by hashing a store
> before and after `Reconciler(path)` + `preflight()`. Pass `read_only=True`
> (what `wv.py preflight` does; its sha256 was measured unchanged) or point it at
> a **copy**, never at an archive you are treating as a file of record.

Its design is the part worth copying, because it is what makes it trustworthy:

- **Three severities, never conflated.** `blocker` = a state the app's own
  importer cannot express (a `UNIQUE` index rejects it). `defect` = imports fine
  but diverges from what WhatsApp's writer produces. `not-checked` = the target
  lacks the table or column the check reads, reported as such rather than folded
  into a silent pass.
- **`report.restorable` is `True` only when every blocker check *ran* and found
  nothing.** A blocker that could not run fails it exactly like a finding does.
  It is deliberately not called `ok`: zero blockers is not a prediction that a
  restore will succeed.
- **It is silent on every native-normal state** (the do-not-fix list below),
  pinned by `tests/test_reconciler_repair.py::test_preflight_is_silent_on_every_native_normal_state`,
  which builds a store exhibiting all of them and asserts the report comes back
  empty. Run just that one if you ever add a check:
  `python -I -X utf8 -m pytest tests/test_reconciler_repair.py -k native_normal -q`.

The checks, in report order:

| Code | Severity | Auto-repair flag |
|---|---|---|
| `jid_raw_string_duplicates` | **blocker** | `dedupe_jids` |
| `chat_jid_row_id_duplicates` | **blocker** | — (WhatsApp's `chat.jid_row_id` is `INTEGER UNIQUE`; this module's own bootstrap DDL omits it, which is how a store built here can reach a state the app's schema forbids) |
| `message_media_impossible` | defect | `drop_impossible_media` |
| `message_status_inbound_transient` | defect | `normalise_inbound_status` |
| `jid_server_out_of_vocabulary` | defect | `prune_out_of_vocabulary_jids` |
| `message_sort_id_zero` | defect | `renumber_zero_sort_ids` |
| `message_receipt_server_timestamp_null` | defect | `backfill_receipt_server_timestamp` |
| `jid_raw_string_blank` | defect | — |
| `message_media_null_in_populated_column` | defect | `backfill_media_sentinels` — offered only when a cohort group holds a single proven value in every column. On the v5 payload none of the 15 does, so the finding carries **no** flag and says why |
| `tool_indexes_present` | defect | `strip_tool_indexes` — this tool's own merge indexes that will stay in the file (a WhatsApp-written store has none) |
| `message_group_sender_missing` | defect | — no boolean flag: the sender must come from a store that still holds it, via `--backfill-group-senders-from <reference>` (an Android msgstore or an iPhone `ChatStorage.sqlite`) |

`Reconciler.repair(RepairOptions…)` applies the named repairs and returns a
`RepairReport`. Repairing is a **write** to the target, so work on a copy.

Observed behaviour on two throwaway synthetic stores (2026-11-06): a clean store
reports `restorable=True` with zero findings; a store seeded with one duplicate
`raw_string` plus one row of each defect class reports `restorable=False`, 1
blocker and 5 defects, each code firing once. A validator nobody has watched
reject something is not a validator.

### The genuine-row invariant, measured on real data (2026-11-13)

Fixture tests prove a repair does what its code says. They cannot prove the code
says the right thing about a real store — and on 2026-11-13 one repair did not,
behind 1,025 passing tests at 100% line and branch coverage.

**The invariant:** a repair may change rows the merge added; it must never delete
or change a row the phone's own WhatsApp wrote. It is checked by matching every
row of every ordinary table by `rowid`, on every common column, against the
phone's own decrypted store (603,486 messages) — 310 tables.

**What the merge itself did** (v5 payload vs the phone's store): 0 genuine rows
lost and 0 changed, in any table. Everything it added sits above the phone's
highest `rowid` — 11,749 `message`, 5,664 `message_media`, 65 `chat` and 65 `jid`
rows — none inserted into a gap.

**What the seven repairs did to a copy of that payload, as first written** —
run one at a time (`wv.py repair --<flag>`, in the order below), each step
measured before the next; `repair --all` on a copy of the phone's own store
reproduced the media figure exactly (287,657 cells in 65,831 rows):

| Repair | Genuine rows changed | Merged rows changed |
|---|---|---|
| `dedupe_jids` | 0 | 48 `jid` removed; 1,890 `message.sender_jid_row_id` and 48 `chat.jid_row_id` re-pointed |
| `drop_impossible_media` | 0 | 4,531 `message_media` removed |
| `normalise_inbound_status` | 0 | 3,348 |
| `backfill_receipt_server_timestamp` | 0 | 11,749 |
| `prune_out_of_vocabulary_jids` | 0 | 15 `jid` and 15 empty `chat` removed |
| `renumber_zero_sort_ids` | 0 | 0 — the only `sort_id = 0` row is the `_id = 1` sentinel, identical in the phone's store |
| **`backfill_media_sentinels`** | **287,657 cells in 65,831 rows** | 5,665 cells |

Throughout, the message set was unchanged (a hash over `(key_id, from_me,
timestamp)` identical before and after), both app `UNIQUE` index DDLs were
accepted afterwards and `integrity_check` returned `ok` — and the run still
rewrote genuine data. A zero-loss proof is blind to this class of damage by
design.

**The defect.** The first `backfill_media_sentinels` filled every NULL in any
`message_media` column whose non-NULL values were all equal. Equal non-NULL
values prove nothing about the NULLs: `metadata_url` is NULL in 65,831 of the
phone's own 65,866 media rows and `''` in the other 35, so the repair overwrote
65,831 genuine NULLs with `''` — likewise `first_viewed_timestamp`,
`media_key_domain`, `premium_message` and `is_offloaded`. It never touched the
15 columns the preflight finding is actually about (all 15 vary natively), so
that finding survived the repair and went on recommending it.

**The fix (2026-11-13).** The repair is confined to the preflight's cohort
groups — columns NULL on exactly the same rows, now verified row by row instead
of by a `(count, sum, min, max)` fingerprint that could collide. Three further
rules came out of an independent adversarial review of that first fix, each
reproduced as a failing test before it was changed:

- the groups are **snapshotted before any repair runs** — `--all` drops
  impossible media rows first, and groups recomputed afterwards could include
  columns the preflight never reported;
- a group is filled **completely or not at all** — filling its provable half
  dissolves the group and the next preflight goes silent while the gap remains;
- "proven" means the **same value byte for byte and type for type** —
  `COUNT(DISTINCT …)` treated `'Img'`/`'IMG'` under `COLLATE NOCASE`, and `0`/`0.0`,
  as one value.

On the v5 payload there is one group of 15 columns and none is constant (2 to
53,829 distinct values), so the repair fills nothing and names them, and the
finding no longer advertises a repair.

**The gate, seen to fail.** The check above is a script kept with the campaign's
evidence rather than in this repository, because it needs a real store:
copy a target, run `wv.py repair --all` on the copy, compare with the phone's
store, and fail on any genuine row deleted or changed — or, when the target *is*
the phone's store, on any change at all.

| Code | Target | Result |
|---|---|---|
| `2daed32` (first version) | the phone's own store | **FAILED** — 65,831 genuine `message_media` rows changed |
| fixed | the phone's own store | **PASS** — `repair --all` is a no-op on all 310 tables |
| fixed | the merged v5 payload | **PASS** — 0 genuine rows deleted or changed |

Run that comparison before trusting any new repair. A repair that is not a
no-op on a store WhatsApp wrote is changing something WhatsApp considers normal.

**What that gate first missed: schema objects.** It compared rows only. `wv.py
repair` opens the store writable, and the default constructor adds four merge
indexes — `idx_chat_jid_row_id`, `idx_jid_raw_string`, `idx_message_chat_row_id`,
`idx_message_key_id` — and on 2026-11-13 it left them in files that had none:
the phone's own store and the v5 payload both carry **0** explicit indexes, and
both repaired copies carried these 4 (+43.9 MB on the phone's
724,455,424-byte store). Whether the importer minds is not established; a
payload meant for a device should match the device's own shape.

The gate was extended to compare indexes, triggers and views too, and was seen
to fail on exactly this (4 indexes added) before anything was changed. Since
2026-11-14 a writable handle on an **existing** store drops the merge indexes it
created when it closes, so the store's index set ends as it began. A store the
handle bootstrapped is this tool's own and keeps them; `preflight` reports any
that will stay (`tool_indexes_present`), and `--strip-tool-indexes` — part of
`--all` — removes them, never touching an index of any other name.

| Code | Target | Rows + schema objects |
|---|---|---|
| before the index fix | the phone's own store | **FAILED** — 4 tool indexes added |
| index fix | the phone's own store | **PASS** — `repair --all` changes no row and no schema object, 310 tables |
| index fix | the merged v5 payload | **PASS** — 0 genuine rows touched, no schema object added or removed |

The file's *bytes* still change on any writable open: pages are written and
freed and the schema cookie moves (17027 → 17035 on the phone's store). It does
not grow, though: WhatsApp's stores run with `auto_vacuum` on and a freelist of
0, and the repaired copies measured the same (the phone's store kept exactly its
176,869 pages), so no `VACUUM` is needed. Keep using `read_only=True` (what
`wv.py preflight` does) for inspection.

### Read-only means read-only, and failures are named (2026-11-14)

A second independent adversarial review, of the index and sender work, found
no blocker or major issue but eight failure paths, all now fixed and each
pinned by a test that failed first:

- **A read-only open created files.** `?mode=ro` on a WAL-mode database still
  creates `-wal`/`-shm` beside it — and it did, next to the iPhone
  `ChatStorage.sqlite` in an archive folder meant to stay byte-identical (the
  two files were moved out again; the database itself was unchanged). Every
  read-only open in this repository — preflight's target, merge sources, the
  sender reference, the acquisition's `Manifest.db`, the GUI's archive opener —
  now goes through one helper that adds `immutable=1` whenever that cannot
  hide data, and falls back to plain `mode=ro` only when a non-empty `-wal` or
  a hot `-journal` exists (`immutable` would ignore its contents).
- **A damaged reference got halfway.** The pre-check read only the schema, so a
  reference with a broken page passed it, `--all` committed, and only the
  backfill failed — naming neither file. The pre-check now runs SQLite's
  `quick_check`, and a backfill that still fails after the repairs says so:
  the repairs listed WERE applied.
- **Swapped paths wrote into the iPhone store.** `repair` used to bootstrap a
  msgstore inside whatever it was given. It now refuses a target that does
  not exist or holds none of the msgstore tables.
- **Ctrl-C committed half a repair.** `except Exception` let `KeyboardInterrupt`
  through un-rolled-back, and `close()` then committed it — in `repair()`,
  the sender backfill, the merge of a source and the jid de-duplication. All
  four now roll back on any interruption.
- **Indexes could still be stranded.** A constructor failing midway, or a
  `close()` blocked by another reader, left the merge indexes behind; the
  first now drops what it built, the second closes anyway and names the fix
  (`--strip-tool-indexes`). The tool's indexes are recognised by name *and*
  definition, so an owner's index that borrows a name is never touched.
- **A content match could borrow a stranger's author.** With an incomplete
  reference, the only same-text row within a second might be a *different*
  message. A content match now has to be one-to-one in both directions and may
  not use a reference row whose key_id belongs to another message already in
  the target; and no sender is written that would make two rows of one message
  identical in `(chat_row_id, from_me, key_id, sender)` — a duplicate message
  key (whether the importer enforces one is not established; the guard is
  cheap insurance).

### The queries, and the native baseline that justifies each one

A merged store should be checked against its **native** counterpart, not against
intuition. These are the checks that found real defects; each is one SQL query
against a plaintext store, and the "native" column is what a phone-written store
measures (603,486 messages, measured 2026-11-06).

Both columns below were produced by running the query against a plaintext store
opened read-only: **native** = the phone's own decrypted store (603,486
messages), **merged** = a store built by this tooling on its native-schema base
(615,235 messages). A second merged lineage (615,676 messages) is quoted where it
differs.

| Check | Native | Merged | Verdict |
|---|---|---|---|
| `SELECT COUNT(*) FROM (SELECT raw_string FROM jid GROUP BY raw_string HAVING COUNT(*)>1)` | **0** | **48** (137 in the other lineage) | **Real defect** |
| `SELECT COUNT(*) FROM message_media mm JOIN message m ON m._id=mm.message_row_id WHERE m.message_type IN (0,4,5,7)` — types that never natively carry media | **0** | **4,531** (same in both lineages) | **Real defect** |
| `SELECT COUNT(*) FROM message WHERE status=1 AND from_me=0` | **0** of 603,486 | **3,348** (3,414) | **Real defect** — a transient *outbound* state on inbound rows |
| `SELECT COUNT(*) FROM jid WHERE server='lid.status'` | **0** (11 distinct `server` values) | **15** (12 distinct) | **Real defect** — outside the native vocabulary |
| `SELECT COUNT(*) FROM message WHERE sort_id=0` | **1** — the `_id=1` sentinel every native file carries | **1** after the scrub; **4,503** in the un-scrubbed lineage | **Real defect** when > 1 |
| `SELECT COUNT(*) FROM message WHERE receipt_server_timestamp IS NULL` | **0** of 603,486; the native sentinel is **-1**, not 0 (536,749 rows carry it) | **11,749** (15,061) | **Real defect** — NULL where WhatsApp's writer uses a sentinel |

Repair cost is not the headline number, and two figures that look contradictory
are answers to two different questions. Both were re-measured read-only on
`msgstore-v5-native-base.db` (726,773,760 B, 431,199 `jid` rows, 615,235
`message` rows) on 2026-11-06:

| Question | Count |
|---|---|
| duplicate `raw_string` groups | **48** |
| surplus `jid` rows (every group member but the lowest `_id`) | **48** |
| `message` rows whose sender is **any** member of a duplicated group | **18,588** |
| `message` rows whose sender is a **surplus** row, i.e. what must be re-pointed | **1,890** |
| `chat` rows whose `jid_row_id` is a surplus row | **48** |
| total referrer updates the repair performs | **1,938** |

So 18,588 is the blast radius of the duplication and 1,890 is the repair cost;
neither refutes the other. The repair was then **run** on a copy of that file
and measured: 48/48 groups collapsed, 48 `jid` rows removed, 1,938 referrers
updated across **112** discovered pointer columns, 0 groups skipped, 615,235
`message` rows before and after, and afterwards **0** pointers at a removed row
and **0** pointers resolving to no `jid` row (excluding WhatsApp's own `0` /
`-1` "no jid" sentinels). The app's own
`CREATE UNIQUE INDEX jid_raw_string_index` went from `IntegrityError` to
accepted, as did `jid_key_new_index`. The campaign's earlier note that a naive
"delete the duplicates" pass leaves 10 behind refers to the second index, below.

**A second unique index exists, and a validator that checks only `raw_string`
reports a false green.** The APK declares `jid_key_new_index` UNIQUE over
(`user`, `server`, `agent`, `device`, `type`). Measured on the same file: **10**
duplicate 5-tuple groups against 48 `raw_string` groups, and that DDL is
rejected on the un-repaired payload. On this payload all 10 are also
`raw_string` duplicates, so the de-duplication clears both — but that is a
property of this file, not a guarantee. A 5-tuple duplicate carrying *distinct*
`raw_string`s is two different contacts by the app's other key, and
`Reconciler.preflight()` reports it as a blocker with **no** automatic repair
rather than merging them silently.

### The do-not-fix list

These states look alarming and are **native-normal** — a phone-written store has
them too, in the same shapes. Re-measured side by side for this document on
2026-11-06 (the last row was added, and measured, on 2026-11-13):

| State | Native | Merged | Why it is not a defect |
|---|---|---|---|
| Orphan messages whose `chat_row_id` resolves to no chat | 12,233 | 12,233 | **Identical in both.** WhatsApp ships them |
| `received_timestamp = 0` | 88,684 | 88,685 (v5 lineage; the 615,676-message `24-reconciled-store` lineage measures 88,888) | Native's own value for most rows |
| `sort_id = 0` on the `_id=1` sentinel row | 1 | 1 | The sentinel is supposed to be there |
| `message.sender_jid_row_id = 0` | 151,055 | 151,055 | WhatsApp's own "no separate sender" value (one-to-one chats, own messages). Not a dangling pointer — a check that counts it as one is a false alarm, and one did on 2026-11-13 |

```sql
-- the two queries behind the first two rows
SELECT COUNT(*) FROM message m LEFT JOIN chat c ON c._id = m.chat_row_id
 WHERE c._id IS NULL;
SELECT COUNT(*) FROM message WHERE received_timestamp = 0;
```

Also on the do-not-fix list, recorded in the campaign's measurement log and
**not** re-measured for this document: 1,727 orphan `receipt_user` rows, 7,704
`_id` gap groups, 4,996 `sort_id`-vs-`timestamp` inversions, 1,498 future
timestamps, and 93.8% NULL `last_message_sort_id` —
all of them in the **native** store. (One caution on that list: "future
timestamps" depends on the cutoff you pick. With "later than now" as the
definition both stores measure 0, so re-derive the definition before you act on
the number.)

Two more entries were on that list with percentages whose **denominator** was
not stated, which made them look wrong when re-measured. Both were re-derived
read-only on `msgstore-v5-native-base.db` on 2026-11-06:

| State | Measured | Note |
|---|---|---|
| `message_details` coverage | **396,795** rows | 64.49% against this store's 615,235 `message` rows; 65.75% against the 603,486 *native* row count the campaign log used. The numerator is the same number — only the denominator moved, which is why "65.7%" and "64.5%" are both defensible and neither is a defect |
| `jid` rows with no `jid_map` entry | **417,849** of 431,199 | The campaign log's "417,716 of 431,134" names a different lineage (the phone's own live-pulled `honor-live-msgstore.db`, whose `jid` table is 65 rows smaller), so the two are not comparable row-for-row — **and the logged numerator is itself wrong**: that store re-measures read-only as **417,784** of 431,134, not 417,716. Both figures were re-derived on 2026-11-06 with a `?mode=ro` connection; prefer these over the campaign log |

**This list is load-bearing.** A validator that flags native-normal states is
worse than no validator: it trains you to ignore it, and then it misses the 48
duplicates that genuinely de-index your database. If you add a payload check,
**measure the native store first and only flag what native does not do** — and
publish both numbers, as above, so the next person can falsify yours.

### What this repository ships today

Be precise about the boundary:

- `Reconciler.preflight()` and `Reconciler.repair()` **exist** as library calls,
  with the severities and repairs listed above, and as the `wv.py preflight`
  (read-only) and `wv.py repair` (opt-in, mutating) subcommands.
- **Nothing runs them automatically.** A `reconcile` that merges a defective
  payload reports success, and a `verify` PASS says nothing about any of this: it
  compares identity pairs only
  ([architecture.md §4](architecture.md#4-guarantee-1--the-zero-loss-proof)).
- The container seal is a separate concern, handled in `Utility/decryptor.py`
  (§3a). A store can be preflight-clean and still sit in a malformed container,
  or be perfectly sealed and full of defects. Check both.
- Neither one makes a merged archive restorable. Nothing in this repository
  stages a file to a device.

---

## 6. What this repository actually exposes

Be clear about the surface, because the gap between "there is a function" and
"there is a feature" is exactly where false claims come from:

- `Utility/decryptor.py` provides **`encrypt_crypt15()`** — a library function
  that produces a key-acceptable crypt15 file, plus the keyless `compute_seal()`
  and `verify_seal()` helpers (§3a). A file it writes is *well-formed*. That is
  not the same as *restorable*, and nothing here has restored one.
- **There is no `wv.py encrypt` subcommand** — verified 2026-11-13: the CLI has
  nine parsers (`acquire`, `decrypt`, `reconcile`, `gaps`, `verify`, `preflight`,
  `repair`, `verify-seal`, `view`), and none of them creates or re-encrypts a
  container (`acquire` only copies existing backup files).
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

## 8. Open leads

Listed so the next person starts ahead, not so anyone thinks a fix exists.

- **A correctly computed container seal.** This is the leading lead and it has
  **never been tested on a device.** Every one of the nine attempts staged a file
  whose final 16 bytes were wrong — zeros, or a donor's checksum against a changed
  payload (§3a). So the earlier claim that "it is not the trailer" was never
  actually established: the trailer was never once correct. Calibrated honestly,
  see §9.

  Before anyone tries it: **a restore attempt is not a cheap experiment.** It
  means reinstalling WhatsApp and re-verifying the number, which deregisters
  whatever device currently holds the account — so a failed attempt can cost you
  the working history you still have. Keep a verified app-written backup
  (`verify_seal` → `True`) as the rollback *before* staging anything, and the
  first file to try is not the merged archive: re-wrap the phone's own current
  database with a correct seal, so success risks no data and failure is
  unambiguously the container's fault.
- **One `logcat` of a failing attempt**, filtered on
  `MessageStoreBackupUtils|BackupFooter|restore>`. Free, read-only, and it would
  separate a seal failure from a jid-suffix mismatch, show whether the `A0M`
  latch fires, and tell us whether the stage-27 re-entry path is involved. This
  is the cheapest open lead by a wide margin.
- **The unexplained ~190 CPU-minutes** (§3b). Not accounted for by any
  hypothesis, including the seal. Until it has an owner, no fix should be
  described as a cure.
- **Unattributed group messages in the merged payload — detected; the real
  orphans repaired; 1,709 turn out to be duplicates, still open** (measured
  2026-11-13/14, read-only except on copies).
  2,779 merged *incoming* group messages — 1,710 text, 1,069 system, across 167
  groups — had `sender_jid_row_id IS NULL`; the phone's own writer attributes
  446,594 of its 446,595 incoming group messages (the last carries `0`, not
  NULL). Restored as-is, those texts would be expected to show no sender —
  inferred from the schema, not tested on a device.

  *Where the senders went.* The campaign chronicle records 7,311 messages
  "inserted by converter (Phase B)" from the iPhone's `ChatStorage.sqlite`. That
  converter dropped `ZGROUPMEMBER` and **re-keyed** the texts (their 32-hex ids
  match no store, and 10 of them even repeat across groups — 9 in two, 1 in
  three — which the phone's own store tolerates too: it holds one key_id
  repeated across chats, and none repeated within one). The 1,069 system
  messages still match the iPhone store by `key_id`, and their senders agree
  1,069/1,069 with the earlier merged lineage. The 1,710 texts match the iPhone
  store only by content — same group, same instant within 1 s, identical text —
  and each has exactly one candidate there, in both iPhone snapshots.

  *What ships now.* `preflight` reports `message_group_sender_missing`, and
  `wv.py repair <payload> --backfill-group-senders-from <reference>` fills the
  sender from a store that still holds it (an Android msgstore or an iPhone
  `ChatStorage.sqlite`): key match first, then a content match that must be
  one-to-one; it never overwrites a sender, never guesses between two
  candidates, never invents a jid row, and counts every case.

  *Correction (2026-11-14): most of the "orphans" are duplicates.* The first
  version reported **2,742 of 2,779 filled** (1,066 by key, 1,676 by content).
  The second adversarial review asked for one more guard — never let a content
  match use a reference row whose own key_id another message in the target
  already carries — and on the real payload that guard fired **1,709 times**:
  for 1,709 of the 1,710 re-keyed texts, the iPhone row they match by content
  has its original id **also in v5, in the same group, at the same instant**
  (1,709/1,709 within 1 s, 1,603 with identical text, 1,677 already carrying a
  sender; all 1,709 are merged rows, none phone-written). The merge imported
  those iPhone messages **twice** — once under the original id, once as the
  converter's re-keyed copy — and 1,676 of the first version's "fills" had put
  an author on a duplicate. Neither the zero-loss proof nor the duplicate-pair
  check could see it: both compare key_ids, and the copies' key_ids differ.

  *By kind* (iPhone type → v5 original; measured read-only 2026-11-14): 1,342
  texts → texts, 200 link messages → texts and 61 documents → documents, all
  with identical text and an attributed original (the 61 originals even hold
  the file) — **1,603 plain duplicates**. The other **106** are iPhone *group
  events* (`ZMESSAGETYPE` 6, 10, 14) whose v5 original is a bare type-7
  system stub with no row in any of the 34 `message_system*` tables: there the
  re-keyed "text" is the only copy of the event's text, shown as an ordinary
  message from nobody, and neither copy represents the event correctly.

  On a copy of v5 with the iPhone store as reference the final code fills
  **1,067** (1,066 system messages by key, 1 text by content), leaves 3 NULL
  (their sender has no jid row in v5) and reports the **1,709 as suspected
  re-keyed duplicates** instead of attributing them. The real-data gate passed
  both ways — 0 genuine rows touched, no schema object changed and no file
  created beside any source on v5, and a no-op (0 candidates) on the phone's
  own store. Removing the duplicates is deliberately not automatic: it deletes
  merged message rows (and whatever points at them) and changes the key_id set
  the zero-loss proof is built on, so it is an owner decision.

  *Removal (owner decision 14.11.2026: remove the 1,603, research the 106).*
  `wv.py repair <payload> --drop-rekeyed-duplicates-from <reference>` deletes a
  copy only when it matches exactly one reference row by content, no other copy
  matches that row, the reference does not hold the copy's own key, exactly one
  incoming message in the same chat carries the row's id with the identical
  text at the identical instant (to the millisecond — true of all 1,603 v5
  pairs: the converter wrote copy and original from one source row), and
  nothing in the store points at the copy (225 `message_row_id`-shaped columns
  discovered from the schema, plus `message_quoted.key_id`; both v5 and the
  phone's own store have **0 triggers and 0 foreign keys**, so nothing else
  would notice a dangling pointer). The removals are written to a manifest and
  fsync'ed after the DELETE and before the commit. `wv.py verify
  --accept-removed <manifest>` accounts for an absent key only under the
  repair's own rule, re-checked against the files. Measured on a copy of the
  repaired v5 payload: **1,603 of 1,709 removed, 106 kept** (text differs — the
  group events), 0 ambiguous, 0 referenced. Against the input, row by row over
  310 tables, the only difference was those 1,603 deleted `message` rows:
  exactly the manifest's set, all incoming with no sender, all 1,603 originals
  still present, 0 dangling pointers. The proof closed with the manifest (1,603
  accepted, 0 missing) and failed without it (1,603 missing); the genuine-row
  gate passed (0 phone-written rows touched, no schema object changed, the
  input payload, the phone's store and the reference unchanged by sha256, no
  `-wal` / `-shm` / `-journal` file created beside any of them), and on the
  phone's own store the option was a no-op.

  *What a fresh adversarial review found (14.11.2026, 4 lenses, every finding
  checked by 3 independent refuters).* The first version tied copy and
  original within 1 s, and its proof re-checked only chat, text and that
  window. Both were too weak. A distinct sender-less message the reference
  lacks, with an identical twin within 1 s, would have been deleted. Worse,
  the proof would then have *accepted* that deletion. A hand-made manifest
  entry could also hide a genuine loss behind any same-text message. Fixed:
  the instant must now match to the millisecond. The proof re-checks the whole
  rule: an incoming sender-less group row, an incoming original that is the
  only carrier of its key, one entry per original. The ordering is now DELETE,
  then manifest plus fsync, then COMMIT, and a manifest of a rolled-back run is
  renamed. Measured on a scratch copy of the final code: each of 33 mutations
  of these guards, the review's surviving ones included, turns a test red, on
  both reference kinds where the guard has one. Re-run on the real payload
  with the final code, the removal took the same 1,603 copies (identical
  manifest set). The limit that remains is stated in README §7: content cannot
  prove identity. A message the reference lacks, with an identical twin at the
  identical millisecond, is still indistinguishable from a copy. The reference
  must therefore be the store the copies were converted from.

  *The 106 are the visible part of 1,884 bare system stubs* (measured
  read-only, 14.11.2026). The phone's own store holds 42,673 type-7 (system)
  messages and **every one** has a row in one of its 34 `message_system*`
  tables: WhatsApp's own writer never leaves a bare stub. v5 holds **1,884**
  type-7 messages with no such row — all merge-only (none in the phone's own
  store), all matching an iPhone event-like row (`ZMESSAGETYPE` 6, 10 or 14) by
  chat and id: the converter imported every iPhone event as a bare stub. The
  106 are exactly the stubs whose iPhone row had text (64 shaped like a phone
  number / jid, 42 like words — a subject or description); that text is what
  became the re-keyed "message from nobody". The other 1,778 had no text. By
  iPhone `(ZMESSAGETYPE, ZGROUPEVENTTYPE)`: (6, 2) 1,215, (10, 2) 255,
  (6, 12) 194, (14, 2) 53, (6, 15) 33, (6, 30) 30, (6, 60) 26, and 22 rarer
  pairs.

  *No mapping to Android system rows can be learned from these stores.* The
  iPhone and the phone share no message id (0 of the iPhone's 3,691 texts are
  in the phone's own store). Matching events by group and instant instead finds
  574 of 1,804 iPhone group events within 3 s of a phone system row, but every
  unambiguous match lands on action_type 11, for five different iPhone event
  types, and 408 iPhone events "match" 213 phone rows — bursts at one instant,
  not a mapping. What WhatsApp does with a bare type-7 stub (skip it, show it as
  unsupported, or fail on it) is **not checked**: the code that loads system
  messages sits in four dex files of the 2.26.42.74 APK (`classes.dex`,
  `classes3`, `classes6`, `classes7` — 75 / 18 / 33 / 39 occurrences of
  `message_system`) that have not been decompiled. Until it is, converting the
  stubs into proper system rows would be a guess about both the event's meaning
  and the app's rendering, and is not done.

  *Since decompiled (14.11.2026, owner decision: detect now, research first).*
  The app's per-message lookup (`GET_SYSTEM_MESSAGE`) returns -1 for a missing
  row instead of failing; the conversation views do not join
  `message_system`; native type-7 rows carry `lookup_tables = 0`, the stubs
  `NULL`. Several action types are legible from the app's own query names
  (12/124/127/144 "added me", 20/123 "joined via invite link", 19/67/146
  encryption notices, 61/69 business-state changes). The code that builds a
  system message for display was not located — it reads through a generic
  table registry — so what the screen shows for a stub stays **not checked**,
  and nothing is converted. `wv.py preflight` now reports the stubs as
  `message_system_row_missing` (DEFECT, no repair): 1,884 on the current
  candidate payload, 0 on the phone's own store.

  A further 3,895 merged rows hold NULL where the native writer stores `0`
  (one-to-one chats and own messages); whether the app treats the two
  differently is unknown, and they are left alone.
- **An older WhatsApp build.** The behaviour was observed on 2.26.42; an earlier
  build may import differently, after which the phone's native device-transfer
  feature could carry the result forward. Unverified — and side-loading an old
  build has its own risks.
- **Device-to-device transfer** instead of backup restore, which uses a different
  ingestion path. Unverified.
- **Future builds** may behave differently in either direction, including
  removing a path that currently works.

If you investigate any of these, **report what you measured, including the
negative results.** A negative result here is worth as much as a positive one.

---

## 9. Scope of these claims

In the interest of not overstating the negative either:

- Device observations come from **one** restore campaign, on **two** Android
  handsets, against WhatsApp Android build **2.26.42**, in October–November 2026.
  The code analysis is of **2.26.42.74**, read from the APK on the owner's own
  handset on 6 November 2026.
- They are **not** a proof about every build, every OEM, iOS, or WhatsApp
  Business.
- Confidence that **every container this project wrote before 2026-11-06 is
  malformed**: **measured, not estimated** — 0 of 12 pass the keyless seal check,
  while 11 of 11 app-written files pass it. That is the one claim here with no
  estimate in it at all.
- Confidence that a **correctly sealed** file gets past the integrity gate and
  shows a progress percentage: **~75–85%.** The gate is a single `if` on one
  string comparison; 11/11 app-written controls pass it and 12/12 of ours fail
  it; and the check is payload-independent. The residual: the jid-suffix leg,
  whatever rejected attempt 6's key (§4 row 6 — still unexplained), and anything
  a static read of the code missed.
- Confidence that such a file then **runs to completion**: **~55–70%** — and the
  reason it is lower is the important part. Everything past the gate is code our
  files have never reached: a `PRAGMA integrity_check` that **deletes** the file
  on non-index errors, the reindex pass, `verifyBackup`. Add the payload defects
  in §5a, which will silently de-index a merged store, and "passes the gate" is
  simply a weaker claim than "finishes".
- Confidence that synthetic-archive restore is **impossible** on this build:
  **low, and lower than it was.** The hypothesis that the importer binds to
  app-written state nobody can reproduce is measurably false. But no restore has
  succeeded, so "unsolved" remains the status, not "solved".

---

## 10. Rule for contributors

**Never write a doc line, README claim, docstring, commit message, or test name
that says or implies a synthetic, merged, or re-encrypted archive can be restored
to a phone.**

It cannot, as far as anyone here has been able to measure. Understanding *why* a
file was rejected is not the same as having restored one. If you find otherwise,
the burden is a reproducible demonstration — the build number, the exact file,
the telemetry from §5 showing MB/s growth, and a completed restore — not an
inference from the key being accepted, and not an inference from a seal that
verifies.

Two corollaries, both earned the hard way:

- **Do not validate a writer with its own reader.** Nine attempts passed a
  round-trip test that structurally could not read the broken field (§3a). A new
  check must be seen to **fail** on deliberately bad input before it counts as a
  check.
- **Do not flag what native does.** Before calling a payload state a defect,
  measure it on a phone-written store. The do-not-fix list in §5a exists because a
  validator that cries wolf is worse than none.
