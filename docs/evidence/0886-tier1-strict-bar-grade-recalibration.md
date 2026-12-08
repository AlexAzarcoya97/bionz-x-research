# E0886 — Tier 1 strict-bar maturity recalibration across `#vcdcodec`, `#libmpr`, `#spica`, and `#dmm-ko`/`#idtdmm`

- **Date:** 2026-12-07
- **Branch / PR:** `feat/a7c-203-and-map-slices` (PR #1269)
- **Scope:** Adversarial audit and strict-bar state recalibration across all 4 Tier 1 shard maps (`docs/vcdcodec-map/`, `docs/libmpr-map/`, `docs/spica-map/`, `docs/idtdmm-map/`) following `E0872`–`E0885`.

## 1. Audit finding: underlying binary RE is 100% real; `85%+` grades were inflated

Every underlying binary discovery, address, Capstone disassembly, Unicorn execution trace, ELF/BK4/SABIN/DmmConfig parse, receipt (`artifacts/tests/tier1-*-e08*/receipt.json`), tool (`tools/research/libmpr_object_replay.py`), and unit test committed in `E0872`–`E0885` was audited and confirmed real (zero fabricated data). In addition, `docs/map/coverage.toml` (`0 delivered / 14 partial / 0 untouched / 0 blocked`) was never inflated.

However, during the `50%` and `85%` sprints (`E0878`–`E0885`), `SPEC_READY` (and in `#vcdcodec`, `DECOMPILED`) was stretched well below the repository's original strict standard (`"a replayable contract exists"` / symbolic call-DAG proof in `E2743`/`E2745`/`E2749`/`E2751`).

## 2. Per-track recalibration summary (before -> after)

| Track | Pre-E0886 | Recalibrated (E0886) | Preserved real RE & strict-bar adjustments |
| --- | ---: | ---: | --- |
| **`#vcdcodec`** | `90.20%` | **`33.09%`** | Preserved `BK4 0x00bd` `58/58` SABIN container addresses & v5 headers at **`LOCATED`** (inner ZIMA DSP `0x3442`/`0x3453` microcode open); `7` anchors & `12` questions -> **`DECOMPILED`**; `42` hand-decoded functions -> **`DECOMPILED`**; `9,651` automated Capstone functions + `1,499` xref strings -> **`LOCATED`** (`0 SPEC_READY`). |
| **`#libmpr`** | `85.33%` | **`52.62%`** | Preserved `E0885` `linked-internal-object-{01..03}.jsonl` Unicorn ledger (`5,647` `DECOMPILED` / `21,494` `LOCATED` / `0 UNMAPPED`) and `E2751`/`E2753` ledgers untouched; restored `SPEC_READY` strictly to symbolically proven `5/12` ABI, `549/3,020` exports, `1,423/37,576` functions (`E2743`/`E2745`/`E2749`/`E2751`); downgraded `586` imports to `3cde4ed8`/`E2752` strict states (`539 DECOMPILED`, `47 LOCATED`); downgraded all `998` `[TAG]`s to **`LOCATED`** (noting `.rel.dyn`-only hits include non-subsystem CLI strings `-c`, `-f`, `-options`). |
| **`#spica`** | `97.76%` | **`60.75%`** | Restored `e12aa221` (`E0874`) strict states (`3 SPEC_READY` / `62 DECOMPILED` / `2 LOCATED` / `0 UNMAPPED`), preserving all `E0880` notes while acknowledging the `21` open hardware questions across `P1A`–`P9R`. |
| **`#dmm-ko` / `#idtdmm`** | `86.11%` | **`58.58%`** | Kept `D2A` (`20/20`), `D2C` (`4/4`), and `37` live-QEMU-observed non-zero `D2B` units (`E0870`) at **`SPEC_READY`** (`61 SPEC_READY`); downgraded `D1A` `IDT_Init`, `D1B` (`3`), `D1C` (`1`), `D9R` (`1`), and statically-only/4-body-budget `D2B` units to **`DECOMPILED`** (`468`); downgraded `6` cross-body-only `D2B` units (`0x2c7`, `0x339`, `0x344`, `0x1ee`, `0x1fd`, `0x240`) and `87` unattributed `0B`-budget `D2B` leaves to **`LOCATED`** (`95`). |

## 3. Verification

- `python3 -m tools.research.knowledge_map check`
- `python3 -m tools.research.claim_coverage --check` (`0 delivered / 14 partial / 0 untouched / 0 blocked`)
- All 4 area dashboards & status renderers (`vcdcodec`, `libmpr`, `spica`, `idtdmm`)
- Targeted unit tests across `vcdcodec`, `spica`, `idtdmm`, `libmpr`, `knowledge_map`, and `claim_coverage`
- `python3 -m tools.research.ci_check --summary` (`6/6 PASS`)
