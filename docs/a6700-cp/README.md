# ILCE-6700 CP simulator reports

These are technical contracts and working guides for the standalone
`sony-a6700-cp` machine and the AP-CP link. They are **not** numbered evidence
records; the dated, hash-pinned evidence is in
[`../evidence/`](../evidence/) as E9218–E9229 and is linked from each report.

| Report | Subject |
| --- | --- |
| [A6700_CP_LOADER_STAGE.md](A6700_CP_LOADER_STAGE.md) | loader containers, bases, boot sequence, MIS/PHY/cpImg |
| [A6700_CP_RESOURCE_CONTRACT.md](A6700_CP_RESOURCE_CONTRACT.md) | resource ids, BK4 maps, window resolver, `GetConfigData` |
| [A6700_CP_UNIT_CONFIG.md](A6700_CP_UNIT_CONFIG.md) | `0x50`/`0x14` unit-config stream and parser |
| [A6700_CP_BACKUP_GENERATION.md](A6700_CP_BACKUP_GENERATION.md) | BK4 block 0/1, placement manifest, `cp_volume.py` |
| [A6700_CP_STREAM_LINK.md](A6700_CP_STREAM_LINK.md) | stream-link `0xF483–0xF485`, `0xF493`, `0xF480`, ADC |
| [A6700_CP_ADC.md](A6700_CP_ADC.md) | `pbl_adc` completion, timer IRQ, ADC cells |
| [A6700_CP_PL330.md](A6700_CP_PL330.md) | PL330/DMA330 `0xF1056000`/`0xF1057000` init |
| [A6700_CP_DISPLAY_AUDIO.md](A6700_CP_DISPLAY_AUDIO.md) | AIF/AIC port network, `0xF3480000` group |
| [A6700_CP_WAIT_MAP.md](A6700_CP_WAIT_MAP.md) | CP waits, queues, INTIDs, producers |
| [A6700_CP_DMAC.md](A6700_CP_DMAC.md) | CP DMAC `0xF6780000`, banks, slots, completion |
| [A6700_CP_AP_LINK.md](A6700_CP_AP_LINK.md) | CP-side ring/doorbell/DMAC AP-link contract |
| [A6700_CP_LINK_AP.md](A6700_CP_LINK_AP.md) | AP-side `cp-link` chardev endpoint |
| [A6700_LINK_PROTOCOL.md](A6700_LINK_PROTOCOL.md) | typed frame codec and Peer state machine |
| [A6700_LINK_HARNESS.md](A6700_LINK_HARNESS.md) | co-sim harness, validation gates, receipts |
| [A6700_CP_LOADER_EXEC.md](A6700_CP_LOADER_EXEC.md) | AArch64 EL3 loader mode, multi-core release, eret |
| [NEXT_SESSION.md](NEXT_SESSION.md) | current branch/PR, frontiers, reproduce command, first five tasks |

Build and probe commands live in the reports; the session workflow, Ghidra
address conventions and fail-closed rules are in
[`../A6700_SESSION_SETUP.md`](../A6700_SESSION_SETUP.md).
