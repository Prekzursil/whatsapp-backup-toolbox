# Viewer + Merger GitHub Product — Scoping (Nov 5, 2026)

> **CORRECTION 2026-11-06.** Wherever this document says "acceptance recipe" or
> "L1+trailer", that recipe is **refuted**: the final 16 bytes are
> `md5(every preceding byte)` and must be computed, and the zlib level is never
> validated. Every container this project wrote before 2026-11-06 is malformed
> (0 of 12 pass the keyless check). The "importer gate on synthetic files" is
> superseded by the measured seal gate. See
> [../restore-reality.md §3](../restore-reality.md).

## Assets found (the build-onto base)

### A. The viewer — `Prekzursil/whatsapp-msgstore-viewer` (GitHub, public fork)
- Fork of absadiki/whatsapp-msgstore-viewer (Kivy desktop app: decrypt + browse msgstore.db)
- Local clone lives under the campaign tree's `tools/oss/` directory (w/ `wmv-venv`); the absolute path is local and not recorded here.
- Fork state: 1 commit ahead ("fix: installation") — PUSHED; NO PR to upstream yet
- Local uncommitted: `main.py` pythonw/no-console fix + `run_wmv.pyw` launcher — NOT pushed
- **Built exes exist**: `build\WhatsAppArchiveViewer\WhatsAppArchiveViewer.exe`, `build\WavDiag\WavDiag.exe` (= "the app we have")
- No workflows, no releases on the fork

### B. The merger — loose scripts in the reunion corpus (no repo)
- `99-final-bundle\tools\`: convert_iphone.py (ChatStorage→msgstore converter), encrypt_reconciled.py (crypt15 encryptor), rescue_tail.py
- Session-built: build_v4*.py / build_v5.py (set-based live-merge, orphan handling, jid remapping, message_media copy)
- Decryption stack: Whatsapp_Chat_Exporter (mbs2026 venv) + wa-crypt-tools knowledge
- **Proven capability**: full cross-platform merge with 0-missing set-proof, write-telemetry verification harness. (~~key-recipe encryption (L1+trailer)~~ — **not a capability**: every container those scripts wrote carries a zeroed or copied 16-byte seal and is malformed; see the correction above. The three legacy encryptors in the campaign tree are superseded and must not be reused.)

### C. Session history (from the local session vault + event ledgers)
- `whatsapp-msgstore-viewer-43df9e87` ledger (Oct 18) — viewer work session
- `whatsapp-mcp-ts-fadaed3b` ledger (Jul 21) — an MCP-for-WhatsApp TS project ("push it and PR it"); **no whatsapp repo materialized** (possibly became fb-messenger-mcp, updated Nov 3)
- The broader AI-session corpus (41,877 sessions, tss manifest) — referenced session sess_af5ac296 was the original reunion-commission session
- **No viewer+merger integrated repo or workflow exists yet** — the idea is scoped but unbuilt

### D. The hard-won knowledge (this campaign — the moat)
- Crypt15 format details: header protobuf (IV slot [8:24], static field4), the `[tag 16][seal 16]` footer layout, and the measured fact that the seal is `md5(file[:-16])` while the zlib level is irrelevant
- The 2.26.42 integrity-gate finding: the importer verifies that seal in `AbstractC3101HAh.A02`/`A03` behind an `if` with no `else`, which is why a wrong seal yields no progress percentage and no error — the actual reverse-engineering result for anyone building restore tooling
- ADB UI-automation harness for the whole registration+restore flow (dump/OCR/verify patterns)

## The product shape (proposed)

**One repo: `whatsapp-reunion-suite`** (or extend the viewer fork) with:
1. `viewer/` — the forked Kivy app (merge local fixes; build via PyInstaller in CI)
2. `merger/` — the corpus scripts productized: CLI (`merge --android X --ios Y --live Z --out msgstore.db`), the set-based verifier, a **payload** pre-flight (duplicate `jid.raw_string` and the other classes in [../restore-reality.md §5a](../restore-reality.md), with the native baselines so it cannot cry wolf), and an encryptor that computes the container seal and is tested against a deliberately-broken-seal negative control
3. `.github/workflows/` — build exes on tag; test merge against fixture DBs; (optional) decrypt-verify integration test using the self-test pattern
4. `docs/` — the campaign chronicle + the technical discoveries

## Open decisions for the owner
- New repo vs extending the viewer fork (GPLv3 inheritance — merger scripts must be GPLv3 if integrated)
- Upstream PR for the viewer fixes (pythonw fix is generally useful)
- Whether the mcp-ts idea (Jul) folds in as a third component
