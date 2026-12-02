# DFE output-path research progress

- image `av-cam.bin` (`16,674,456` B)
- sha256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`

**Overall maturity: 91.55 %**

| Metric | Weight | Maturity | Denominator |
| --- | ---: | ---: | ---: |
| Research contracts | 20% | 67.62 % | 21 |
| Target MMIO pages | 10% | 96.55 % | 29 |
| Register sites | 30% | 100.00 % | 592 |
| Accessor functions | 25% | 99.39 % | 66 |
| DFE-path strings | 15% | 90.15 % | 477 |

## Domains

| Domain | Phase | Contracts | Pages | Registers | Functions | Strings | Maturity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| O1A DfeTop IRQ router, mailbox & status bits | 1 | 3 | 5 | 44 | 6 | 157 | 90.98 % |
| O1B Sensor timing: DrvSGC, SyncSeq & P2S | 1 | 3 | 5 | 215 | 5 | 39 | 98.97 % |
| O1C Receiver: SLVS-EC & Ifmt framing | 1 | 2 | 2 | 73 | 4 | 78 | 95.50 % |
| O2A Formatter core & Ofmt_OfSgc | 2 | 2 | 6 | 168 | 5 | 23 | 99.41 % |
| O2B Formatter output: Ofmt_OutSgc, Mwrap & TrsSgc | 2 | 3 | 2 | 80 | 25 | 13 | 98.86 % |
| O2C RdcW0 & AIF RAW DMA writers | 2 | 3 | 5 | 0 | 5 | 97 | 99.09 % |
| O2D IIF/MIF handoff into the ISP | 2 | 2 | 4 | 12 | 16 | 10 | 95.91 % |
| O2E Stock preview arming sequence | 2 | 3 | 0 | 0 | 0 | 60 | 67.46 % |
| O9R Residue: unattributed DFE-path items | 2 | 0 | 0 | 0 | 0 | 0 | 0.00 % |
