# ILCE-6700 CP simulator reports

These are technical contracts and working guides for the standalone
`sony-a6700-cp` machine and the AP-CP link. They are **not** numbered evidence
records; the dated, hash-pinned evidence is in
[`../evidence/`](../evidence/) as E9218–E9229 and is linked from each report.

| Report | Subject |
| --- | --- |
| [9230-a6700-cp-loader-stage.md](../evidence/9230-a6700-cp-loader-stage.md) | loader containers, bases, boot sequence, MIS/PHY/cpImg |
| [9231-a6700-cp-resource-contract.md](../evidence/9231-a6700-cp-resource-contract.md) | resource ids, BK4 maps, window resolver, `GetConfigData` |
| [9232-a6700-cp-unit-config.md](../evidence/9232-a6700-cp-unit-config.md) | `0x50`/`0x14` unit-config stream and parser |
| [9233-a6700-cp-backup-generation.md](../evidence/9233-a6700-cp-backup-generation.md) | BK4 block 0/1, placement manifest, `cp_volume.py` |
| [9234-a6700-cp-stream-link.md](../evidence/9234-a6700-cp-stream-link.md) | stream-link `0xF483–0xF485`, `0xF493`, `0xF480`, ADC |
| [9235-a6700-cp-adc.md](../evidence/9235-a6700-cp-adc.md) | `pbl_adc` completion, timer IRQ, ADC cells |
| [9236-a6700-cp-pl330.md](../evidence/9236-a6700-cp-pl330.md) | PL330/DMA330 `0xF1056000`/`0xF1057000` init |
| [9237-a6700-cp-display-audio.md](../evidence/9237-a6700-cp-display-audio.md) | AIF/AIC port network, `0xF3480000` group |
| [9238-a6700-cp-wait-map.md](../evidence/9238-a6700-cp-wait-map.md) | CP waits, queues, INTIDs, producers |
| [9239-a6700-cp-dmac.md](../evidence/9239-a6700-cp-dmac.md) | CP DMAC `0xF6780000`, banks, slots, completion |
| [9240-a6700-cp-ap-link.md](../evidence/9240-a6700-cp-ap-link.md) | CP-side ring/doorbell/DMAC AP-link contract |
| [9241-a6700-cp-link-ap.md](../evidence/9241-a6700-cp-link-ap.md) | AP-side `cp-link` chardev endpoint |
| [9242-a6700-link-protocol.md](../evidence/9242-a6700-link-protocol.md) | typed frame codec and Peer state machine |
| [9243-a6700-link-harness.md](../evidence/9243-a6700-link-harness.md) | co-sim harness, validation gates, receipts |
| [9244-a6700-cp-loader-exec.md](../evidence/9244-a6700-cp-loader-exec.md) | AArch64 EL3 loader mode, multi-core release, eret |
| [NEXT_SESSION.md](NEXT_SESSION.md) | current branch/PR, frontiers, reproduce command, first five tasks |

Build and probe commands live in the reports; the session workflow, Ghidra
address conventions and fail-closed rules are in
[`../A6700_SESSION_SETUP.md`](../A6700_SESSION_SETUP.md).
