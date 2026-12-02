# DFE output-path research progress

- image `av-cam.bin` (`16,674,456` B)
- sha256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`

**Overall maturity: 72.10 %**

| Metric | Weight | Maturity | Denominator |
| --- | ---: | ---: | ---: |
| Research contracts | 20% | 59.76 % | 21 |
| Target MMIO pages | 10% | 80.00 % | 29 |
| Register sites | 30% | 85.09 % | 592 |
| Accessor functions | 25% | 64.62 % | 66 |
| DFE-path strings | 15% | 69.76 % | 477 |

## Domains

| Domain | Phase | Contracts | Pages | Registers | Functions | Strings | Maturity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| O1A DfeTop IRQ router, mailbox & status bits | 1 | 3 | 5 | 44 | 6 | 157 | 70.93 % |
| O1B Sensor timing: DrvSGC, SyncSeq & P2S | 1 | 3 | 5 | 215 | 5 | 39 | 84.64 % |
| O1C Receiver: SLVS-EC & Ifmt framing | 1 | 2 | 2 | 73 | 4 | 78 | 89.84 % |
| O2A Formatter core & Ofmt_OfSgc | 2 | 2 | 6 | 168 | 5 | 23 | 94.41 % |
| O2B Formatter output: Ofmt_OutSgc, Mwrap & TrsSgc | 2 | 3 | 2 | 80 | 25 | 13 | 56.71 % |
| O2C RdcW0 & AIF RAW DMA writers | 2 | 3 | 5 | 0 | 5 | 97 | 62.00 % |
| O2D IIF/MIF handoff into the ISP | 2 | 2 | 4 | 12 | 16 | 10 | 46.59 % |
| O2E Stock preview arming sequence | 2 | 3 | 0 | 0 | 0 | 60 | 67.46 % |
| O9R Residue: unattributed DFE-path items | 2 | 0 | 0 | 0 | 0 | 0 | 0.00 % |
