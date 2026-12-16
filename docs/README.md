# Documentation

Start at the [project README](../README.md) for what the tool is, how to install
it, and the quickstarts.

## User-facing

| Document | Read it when |
|---|---|
| **[decryption.md](decryption.md)** | You need a decryptable backup and its key. Covers crypt12/14/15, where Android keeps local backups, what the 64-digit end-to-end key is and where to find it, and every failure message with its real cause. |
| **[restore-reality.md](restore-reality.md)** | **Before** you assume you can push a merged archive back onto a phone. Nobody here has. Explains exactly how far it gets, the 16-byte container seal that stops it (measured from WhatsApp's own code), which hypotheses are now settled, the payload defects an importer swallows in silence, and why it is still an open problem. |
| **[architecture.md](architecture.md)** | You want the module map, the data flow, and the precise scope of the zero-loss proof and the gap report — what they prove and what they do not. |
| **[limitations.md](limitations.md)** | You want the honest ledger: permanently unrecoverable data, capabilities that do not exist, claims that are merely unverified, and open engineering residuals. |

If you only read one, read **[restore-reality.md](restore-reality.md)**. It is the
document whose absence would mislead you most.

> **A correction superseded part of these documents on 2026-11-06.** The
> "acceptance recipe" (zlib level 1 plus a donor's 16-byte trailer) and the
> "undocumented importer gate on file provenance" are both **withdrawn**: the
> trailer is a computed `md5` seal and the zlib level is informational. If you
> find a line anywhere in this repository that still asserts either, it is a
> documentation bug — see [restore-reality.md §3](restore-reality.md) for what
> replaced them.

## Internal

`program/` holds the program records — plan, decision log, gate verdicts, and the
campaign chronicle. They are historical working documents, written for the
maintainers rather than for users, and they are not kept in sync with the
user-facing docs above.

## Conventions these documents follow

- **Measured, not asserted.** A number appears with the command that produced it
  and the date it was produced, or it does not appear.
- **"Unverified" is a valid answer** and is written as such. It is not the same as
  "broken", and neither is folded into "works".
- **No capability is described as working unless it was observed working.** Where
  something only half-works, the document says which half.
- **Placeholder secrets only.** No real key, phone number, or message content
  appears in any example, anywhere.
