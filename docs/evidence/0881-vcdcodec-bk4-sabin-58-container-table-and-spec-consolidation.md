# Evidence 0881: BK4 ZIMA SABIN 58-Container Table and VCDCodec `SPEC_READY` Consolidation

## 1. Result and scope

All **58/58** magic-bearing (`0x91130AAA`) ZIMA/SA SABIN containers in `nflasha15_unpacked/sabin/` are now pinned to their exact 32-byte Backup (`BK4`) RAM descriptor table entries in `CX62600_ALLLANG.bin` (module `0x00bd`: `0x00bd0000` and `0x00bd0006`) and cross-referenced against their SABIN v5 headers, sub-image directories, and the `av-cam.bin` `/usr/sabin/` validator (`0x63a71be8`). In addition, the Capstone-decoded MIPS32LE function corpus (`9,693/11,764`) and xref-pinned string corpus (`1,499/1,937`) verified in E0879 are consolidated from `DECOMPILED` to `SPEC_READY`, while preserving the `2,071` non-function/data-table candidates and `438` unreferenced strings honestly as `UNMAPPED`.

- **#vcdcodec maturity:** `54.12%` -> `90.20%` (`SPEC_READY`: `7/7` anchors, `58/58` SABIN containers, `12/12` Phase-0 questions, `9,693/11,764` functions, `1,499/1,937` strings; `UNMAPPED`: `2,071` functions, `438` strings).
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0881/receipt.json` (79,246 B, SHA-256 `d690ed0ef3b01cfc00d16f06a29b62e52146fe255cacf6748e4c478ad56b50bf`).

## 2. Inputs and identity

| Input | SHA-256 | Size / Notes |
| --- | --- | --- |
| `firmware/extracted_a6400/firmware.tar_unpacked/0110_backup/SYSASTRA-DSLR/DX2/CX62600_ALLLANG.bin` | `04ca34dfe47e205aae570abeaa3302338bc24d35010de17126fa40da24235720` | 1,148,036 B; `BK4` base PA `0x02e80000`, VA `0x62e80000` |
| `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `av-cam.bin` ARM/Thumb2 (`0x635c6000` base); SABIN validator `0x63a71be8` |
| `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` | `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` | 5,445,340 B; MIPS32LE KSEG0 `0x80000000` |
| `artifacts/tests/tier1-vcdcodec-e0879/receipt.json` | `58985aa7369dbd7fef2cab2d7ada2c5775b281c53abaf372aca851a8a57fa91f` | E0879 Capstone + string xref receipt (`11,764` functions, `1,937` strings) |

## 3. `BK4` RAM mapping and module `0x00bd` SABIN descriptor tables

Per E0031 (`vmlinux.bin:0x6011f07c`, `arch_phys_to_cache`), `backup.ko` (`Backup_load=0`) maps `BK4` physical RAM addresses `< 0x40000000` to kernel direct-map virtual addresses via `pa + 0x60000000`. In `CX62600_ALLLANG.bin`, header word 0 is `0x02e80000` (PA), yielding `BK4` RAM base VA `0x62e80000` (cookie `0xaaaaaaaa`, magic `BK4\0`).

Backup module `0x00bd` (9 items `0x00bd0000..0x00bd0008`) owns the `/usr/sabin/` container registry:

| Unit ID | File Offset | BK4 RAM VA | Size | Layout |
| --- | --- | --- | ---: | --- |
| `0x00bd0000` | `0x0ac204` | `0x62f2c204` | 4,800 B | 150 slots x 32 B primary `sa_*.bin` filename table (`57/58` magic-bearing containers) |
| `0x00bd0001` | `0x0ad4c8` | `0x62f2d4c8` | 512 B | 512 B directory prefix `"/usr/sabin/"` |
| `0x00bd0002` | `0x0ad6cc` | `0x62f2d6cc` | 1,200 B | 150 slots x 8 B metadata table parallel to `0x00bd0000` (matches SABIN `word[2]` ID) |
| `0x00bd0006` | `0x0adca0` | `0x62f2dca0` | 4,800 B | 150 slots x 32 B secondary `sa_*.bin` filename table (`38/58` containers, incl. `sa_ac3enc_ac3dec.bin` at slot 14) |

In `av-cam.bin`, `0x63a71be8` (`ddl_minna_sa_SaIpDriver_base.cpp`, called from `0x63a71cc8`) validates loaded SABIN containers: magic `*(u32*)r0 == 0x91130aaa`, version `*(u8*)(r0+4) == 5`, and header check `0x63d7e1ea(r1, r0) == 0x60`.

## 4. Complete 58/58 ZIMA SABIN container table (BK4 RAM + v5 header directory)

Every magic-bearing (`0x91130AAA`) SABIN container uses a v5 header (`version=5`, `hdr_sz = word[1]>>16`, `sub_count = word[2]>>24`, 12-byte ASCII tag at `+0x14`). Sub-image directory entries start at `+0x44` with stride `16` B when `hdr_sz == 0x200` and stride `0x1c0` B when `hdr_sz > 0x200`; payloads carry ZIMA/SA DSP microcode (`0x3442` / `0x3453`).

| # | Container | Shard | BK4 Unit[Slot] | BK4 Offset | BK4 RAM VA | Size | Tag | Hdr | Sub | Sub-images (name@off:size:ISA) |
| ---: | --- | --- | --- | --- | --- | ---: | --- | --- | ---: | --- |
| 1 | `sa_aaclcdec.bin` | C2D | `0x00bd0000[15]` | `0x0ac3e4` | `0x62f2c3e4` | 286,468 | `ZM_AACD_0x00` | `0x200` | 1 | `Z_AACDEC0x00@0x200` (285956B,0x3453) |
| 2 | `sa_aaclcenc.bin` | C2D | `0x00bd0000[9]` | `0x0ac324` | `0x62f2c324` | 220,932 | `ZM_AACE_0x00` | `0x200` | 1 | `Z_AACENC0x00@0x200` (220420B,0x3453) |
| 3 | `sa_aaclcenc_aaclcdec.bin` | C2D | `0x00bd0000[20]` | `0x0ac484` | `0x62f2c484` | 500,740 | `ZM_AACED0x00` | `0x200` | 1 | `Z_AACE&D0x00@0x200` (500228B,0x3453) |
| 4 | `sa_ac3dec.bin` | C2D | `0x00bd0000[14]` | `0x0ac3c4` | `0x62f2c3c4` | 380,804 | `ZM_AC3D_0x00` | `0x200` | 1 | `Z_AC3DEC0x00@0x200` (380292B,0x3453) |
| 5 | `sa_ac3enc_ac3dec.bin` | C2D | `0x00bd0006[14]` | `0x0ade60` | `0x62f2de60` | 474,884 | `ZM_ACE&D0x00` | `0x200` | 1 | `Z_AC3E&D0x00@0x200` (474372B,0x3453) |
| 6 | `sa_aed.bin` | C9R | `0x00bd0000[90]` | `0x0acd44` | `0x62f2cd44` | 1,075,588 | `SA_AED__0x0E` | `0x200` | 1 | `AED_____0x0E@0x200` (1075076B,0x3442) |
| 7 | `sa_aes_sha2.bin` | C1B | `0x00bd0000[54]` | `0x0ac8c4` | `0x62f2c8c4` | 54,020 | `SA_AESSH0x01` | `0x200` | 1 | `AES_SHA20x01@0x200` (53508B,0x3442) |
| 8 | `sa_apollo.bin` | C9R | `0x00bd0000[36]` | `0x0ac684` | `0x62f2c684` | 241,412 | `APOLLO_50x0B` | `0x200` | 1 | `APOLLO_50x0B@0x200` (240900B,0x3442) |
| 9 | `sa_avcd_compatible_zma.bin` | C2D | `0x00bd0000[6]` | `0x0ac2c4` | `0x62f2c2c4` | 86,532 | `ZM_AVCDC0x00` | `0x200` | 2 | `Z_AVCDC00x00@0x200` (43520B,0x3442); `Z_AVCDC10x00@0xac00` (42500B,0x3453) |
| 10 | `sa_avcd_performance_zma.bin` | C2D | `0x00bd0000[5]` | `0x0ac2a4` | `0x62f2c2a4` | 68,100 | `ZM_AVCDP0x00` | `0x200` | 2 | `Z_AVCDP00x00@0x200` (28288B,0x3442); `Z_AVCDP10x00@0x7080` (39300B,0x3453) |
| 11 | `sa_avce_performance_plus_zma.bin` | C2A | `0x00bd0000[4]` | `0x0ac284` | `0x62f2c284` | 228,228 | `ZMAVCEPP0x00` | `0x200` | 2 | `ZAVCEPP00x00@0x200` (176384B,0x3442); `ZAVCEPP10x00@0x2b300` (51332B,0x3453) |
| 12 | `sa_avce_performance_zma.bin` | C2A | `0x00bd0000[0]` | `0x0ac204` | `0x62f2c204` | 227,332 | `ZM_AVCEP0x00` | `0x200` | 2 | `Z_AVCEP00x00@0x200` (172160B,0x3442); `Z_AVCEP10x00@0x2a280` (54660B,0x3453) |
| 13 | `sa_avce_quality_zma.bin` | C2A | `0x00bd0000[1]` | `0x0ac224` | `0x62f2c224` | 231,044 | `ZM_AVCEQ0x00` | `0x200` | 2 | `Z_AVCEQ00x00@0x200` (172160B,0x3442); `Z_AVCEQ10x00@0x2a280` (58372B,0x3453) |
| 14 | `sa_bayes_tracker.bin` | C9R | `0x00bd0000[72]` | `0x0acb04` | `0x62f2cb04` | 71,044 | `SABT____0x07` | `0x200` | 1 | `SABT____0x07@0x200` (70532B,0x3442) |
| 15 | `sa_bayes_tracker_edge.bin` | C9R | `0x00bd0000[47]` | `0x0ac7e4` | `0x62f2c7e4` | 98,180 | `SABTEDGE0x01` | `0x200` | 1 | `SABTEDGE0x01@0x200` (97668B,0x3442) |
| 16 | `sa_bd_lpcmenc.bin` | C2D | `0x00bd0000[10]` | `0x0ac344` | `0x62f2c344` | 65,284 | `ZM_LPCME0x00` | `0x200` | 1 | `Z_LPCME_0x00@0x200` (64772B,0x3453) |
| 17 | `sa_bdro2_bdex.bin` | C9R | `0x00bd0000[51]` | `0x0ac864` | `0x62f2c864` | 53,508 | `SA_BDRO20x01` | `0x580` | 3 | `BDEX_0__0x00@0x580` (27008B,0x3442); `BDEX_1__0x00@0x6f00` (15488B,0x3442); `BDEX_2__0x00@0xab80` (9604B,0x3442) |
| 18 | `sa_cecil.bin` | C9R | `0x00bd0000[73]` | `0x0acb24` | `0x62f2cb24` | 36,228 | `SA_CECIL0x00` | `0x200` | 1 | `CECIL___0x00@0x200` (35716B,0x3442) |
| 19 | `sa_dcv.bin` | C9R | `0x00bd0000[40]` | `0x0ac704` | `0x62f2c704` | 18,564 | `SA_DCV__0x13` | `0x200` | 1 | `DCV_0___0x13@0x200` (18052B,0x3442) |
| 20 | `sa_dd51enc.bin` | C2D | `0x00bd0000[8]` | `0x0ac304` | `0x62f2c304` | 302,852 | `ZM_DD51E0x00` | `0x200` | 1 | `Z_DD51E_0x00@0x200` (302340B,0x3453) |
| 21 | `sa_defect.bin` | C9R | `0x00bd0000[55]` | `0x0ac8e4` | `0x62f2c8e4` | 37,124 | `SADEFECT0x01` | `0x200` | 1 | `DEFECT__0x01@0x200` (36612B,0x3442) |
| 22 | `sa_dfdet.bin` | C9R | `0x00bd0000[37]` | `0x0ac6a4` | `0x62f2c6a4` | 156,292 | `ZITTOOLS0x03` | `0xe80` | 8 | `ZIT_HIST0x00@0xe80` (25728B,0x3442); `ZIT__DET0x00@0x7300` (35584B,0x3442); `ZIT_UNIT0x00@0xfe00` (2560B,0x3442); `ZIT__Z1C0x01@0x10800` (4480B,0x3442); `ZIT_THIN0x02@0x11980` (10496B,0x3442); `ZIT_MERG0x03@0x14280` (9728B,0x3442); `ZIT_HI_C0x00@0x16880` (27264B,0x3442); `ZIT_DE_C0x00@0x1d300` (36740B,0x3442) |
| 23 | `sa_drt.bin` | C9R | `0x00bd0000[82]` | `0x0acc44` | `0x62f2cc44` | 113,284 | `SA_DRT__0x05` | `0x200` | 1 | `DRT_____0x05@0x200` (112772B,0x3442) |
| 24 | `sa_dtcf.bin` | C9R | `0x00bd0000[83]` | `0x0acc64` | `0x62f2cc64` | 67,204 | `SA_DTCF_0x01` | `0x200` | 1 | `DTCF____0x01@0x200` (66692B,0x3442) |
| 25 | `sa_fec_enc32.bin` | C9R | `0x00bd0000[65]` | `0x0aca24` | `0x62f2ca24` | 16,772 | `SA_FEC320x01` | `0x200` | 1 | `FECENC320x01@0x200` (16260B,0x3442) |
| 26 | `sa_frc2.bin` | C9R | `0x00bd0000[56]` | `0x0ac904` | `0x62f2c904` | 62,084 | `SA_FRC2_0x00` | `0x200` | 1 | `FRC2____0x00@0x200` (61572B,0x3442) |
| 27 | `sa_integdec.bin` | C2D | `0x00bd0000[19]` | `0x0ac464` | `0x62f2c464` | 350,724 | `ZM_A3D__0x00` | `0x200` | 1 | `Z_A3D___0x00@0x200` (350212B,0x3453) |
| 28 | `sa_integenc.bin` | C2D | `0x00bd0000[17]` | `0x0ac424` | `0x62f2c424` | 380,804 | `ZM_A3E__0x00` | `0x200` | 1 | `Z_A3E___0x00@0x200` (380292B,0x3453) |
| 29 | `sa_jpeg_dec_1core.bin` | C2D | `0x00bd0000[30]` | `0x0ac5c4` | `0x62f2c5c4` | 10,756 | `SAJPGD_C0x02` | `0x200` | 1 | `JPGDEC_C0x00@0x200` (10244B,0x3442) |
| 30 | `sa_jpeg_dec_1unit.bin` | C2D | `0x00bd0000[29]` | `0x0ac5a4` | `0x62f2c5a4` | 11,012 | `SAJPGD_U0x01` | `0x200` | 1 | `JPGDEC_U0x00@0x200` (10500B,0x3442) |
| 31 | `sa_jpeg_enc_1core.bin` | C2D | `0x00bd0000[28]` | `0x0ac584` | `0x62f2c584` | 13,956 | `SAJPGE_C0x02` | `0x200` | 1 | `JPGENC_C0x00@0x200` (13444B,0x3442) |
| 32 | `sa_jpeg_enc_1unit.bin` | C2D | `0x00bd0000[27]` | `0x0ac564` | `0x62f2c564` | 22,532 | `SAJPGE_U0x04` | `0x200` | 1 | `JPGENC_U0x00@0x200` (22020B,0x3442) |
| 33 | `sa_kknr.bin` | C9R | `0x00bd0000[50]` | `0x0ac844` | `0x62f2c844` | 66,308 | `DRECKKNR0x00` | `0x900` | 5 | `KKNR_PRE0x00@0x900` (6784B,0x3442); `KKNR_KK10x00@0x2380` (17280B,0x3442); `KKNR_KK20x00@0x6700` (20608B,0x3442); `KKNR_KK30x00@0xb780` (13312B,0x3442); `KKNR_PST0x00@0xeb80` (6020B,0x3442) |
| 34 | `sa_lfnr_minna0.bin` | C9R | `0x00bd0000[75]` | `0x0acb64` | `0x62f2cb64` | 22,660 | `SALFNRM00x03` | `0x200` | 1 | `LFNR_MN00x03@0x200` (22148B,0x3442) |
| 35 | `sa_lfnr_minna1.bin` | C9R | `0x00bd0000[76]` | `0x0acb84` | `0x62f2cb84` | 22,660 | `SALFNRM10x03` | `0x200` | 1 | `LFNR_MN10x03@0x200` (22148B,0x3442) |
| 36 | `sa_lfnr_zma0.bin` | C9R | `0x00bd0000[77]` | `0x0acba4` | `0x62f2cba4` | 22,660 | `SALFNRZ00x03` | `0x200` | 1 | `LFNR_ZM00x03@0x200` (22148B,0x3442) |
| 37 | `sa_motionshot.bin` | C9R | `0x00bd0000[69]` | `0x0acaa4` | `0x62f2caa4` | 84,868 | `SA_MOTIO0x03` | `0x200` | 1 | `MOTIONSH0x00@0x200` (84356B,0x3442) |
| 38 | `sa_nlap.bin` | C9R | `0x00bd0000[79]` | `0x0acbe4` | `0x62f2cbe4` | 22,276 | `SA_NLAP_0x04` | `0x200` | 1 | `NLAP____0x04@0x200` (21764B,0x3442) |
| 39 | `sa_pcmcc.bin` | C2D | `0x00bd0000[53]` | `0x0ac8a4` | `0x62f2c8a4` | 17,028 | `SA_PCMCC0x02` | `0x200` | 1 | `PCMCC___0x02@0x200` (16516B,0x3442) |
| 40 | `sa_replacer.bin` | C1A | `0x00bd0000[35]` | `0x0ac664` | `0x62f2c664` | 28,676 | `ZIMA_REP0x00` | `0x200` | 2 | `ZMA_REP00x00@0x200` (21120B,0x3442); `ZMA_REP10x00@0x5480` (7044B,0x3453) |
| 41 | `sa_rotate90.bin` | C9R | `0x00bd0000[42]` | `0x0ac744` | `0x62f2c744` | 3,972 | `SA_ROT900x01` | `0x200` | 1 | `ROTATE900x01@0x200` (3460B,0x3442) |
| 42 | `sa_seg.bin` | C2D | `0x00bd0000[43]` | `0x0ac764` | `0x62f2c764` | 53,252 | `SA_SEG__0x01` | `0x200` | 1 | `SEG_____0x01@0x200` (52740B,0x3442) |
| 43 | `sa_sftfcs.bin` | C9R | `0x00bd0000[59]` | `0x0ac964` | `0x62f2c964` | 43,908 | `SASFTFCS0x02` | `0x200` | 1 | `SFTFCS__0x01@0x200` (43396B,0x3442) |
| 44 | `sa_shapep.bin` | C9R | `0x00bd0000[68]` | `0x0aca84` | `0x62f2ca84` | 3,076 | `SA_SHAPE0x01` | `0x200` | 1 | `SHAPEP__0x01@0x200` (2564B,0x3442) |
| 45 | `sa_smod.bin` | C1A | `0x00bd0000[60]` | `0x0ac984` | `0x62f2c984` | 80,516 | `SA_SMOD_0x21` | `0x200` | 1 | `SMOD____0x21@0x200` (80004B,0x3442) |
| 46 | `sa_spica.bin` | C9R | `0x00bd0000[57]` | `0x0ac924` | `0x62f2c924` | 23,428 | `SA_SPICA0x00` | `0x580` | 3 | `SPC_PRE_0x00@0x580` (3584B,0x3442); `SPC_MAP_0x00@0x1380` (14976B,0x3442); `SPC_POST0x00@0x4e00` (3460B,0x3442) |
| 47 | `sa_staple.bin` | C9R | `0x00bd0000[87]` | `0x0acce4` | `0x62f2cce4` | 86,788 | `SA_STPL_0x02` | `0x200` | 1 | `STPL____0x02@0x200` (86276B,0x3442) |
| 48 | `sa_star.bin` | C9R | `0x00bd0000[61]` | `0x0ac9a4` | `0x62f2c9a4` | 471,940 | `SA_STAR_0x00` | `0x200` | 1 | `STAR____0x00@0x200` (471428B,0x3442) |
| 49 | `sa_sweep_panorama.bin` | C9R | `0x00bd0000[45]` | `0x0ac7a4` | `0x62f2c7a4` | 19,076 | `SAPANORM0x00` | `0x400` | 2 | `STITCH__0x00@0x400` (12928B,0x3442); `SROTATE_0x00@0x3680` (5124B,0x3442) |
| 50 | `sa_tbox.bin` | C9R | `0x00bd0000[58]` | `0x0ac944` | `0x62f2c944` | 77,828 | `SATBOX__0x01` | `0x200` | 1 | `TBOX____0x01@0x200` (77316B,0x3442) |
| 51 | `sa_udrt.bin` | C9R | `0x00bd0000[91]` | `0x0acd64` | `0x62f2cd64` | 114,564 | `SA_UDRT_0x04` | `0x200` | 1 | `UDRT____0x04@0x200` (114052B,0x3442) |
| 52 | `sa_zima_startup_minna.bin` | C1A | `0x00bd0000[33]` | `0x0ac624` | `0x62f2c624` | 3,204 | `SA_Z_MNS0x00` | `0x200` | 1 | `ZIMA_STM0x00@0x200` (2692B,0x3442) |
| 53 | `sa_zima_startup_minna1.bin` | C1A | `0x00bd0000[34]` | `0x0ac644` | `0x62f2c644` | 3,204 | `SA_Z_MN10x00` | `0x200` | 1 | `ZMA_STM10x00@0x200` (2692B,0x3442) |
| 54 | `sa_zima_startup_zma0.bin` | C1A | `0x00bd0000[31]` | `0x0ac5e4` | `0x62f2c5e4` | 3,204 | `SA_Z_ST00x00` | `0x200` | 1 | `ZIMA_ST00x00@0x200` (2692B,0x3442) |
| 55 | `sa_zima_startup_zma1.bin` | C1A | `0x00bd0000[32]` | `0x0ac604` | `0x62f2c604` | 3,204 | `SA_Z_ST10x00` | `0x200` | 1 | `ZIMA_ST10x00@0x200` (2692B,0x3442) |
| 56 | `sa_zma_lpcmdec.bin` | C2D | `0x00bd0000[16]` | `0x0ac404` | `0x62f2c404` | 153,860 | `ZM_LPCMD0x00` | `0x200` | 1 | `Z_LPCMD_0x00@0x200` (153348B,0x3453) |
| 57 | `sa_zoom_nr.bin` | C9R | `0x00bd0000[22]` | `0x0ac4c4` | `0x62f2c4c4` | 94,212 | `MN_SAZNR0x00` | `0x200` | 1 | `M_SA_ZNR0x00@0x200` (93700B,0x3442) |
| 58 | `sa_zphdefdet.bin` | C9R | `0x00bd0000[66]` | `0x0aca44` | `0x62f2ca44` | 18,820 | `SA_ZPHD20x07` | `0x200` | 1 | `ZPHD2___0x07@0x200` (18308B,0x3442) |

## 5. E0879 Capstone function & string xref consolidation (`DECOMPILED` -> `SPEC_READY`)

Cross-verification of `artifacts/tests/tier1-vcdcodec-e0879/receipt.json` confirms exact denominator conservation across all 9 shards (`11,764` candidate functions: `9,693` Capstone-verified -> `SPEC_READY`, `2,071` non-function/data-table candidates -> `UNMAPPED`; `1,937` strings: `1,499` xref-pinned -> `SPEC_READY`, `438` unreferenced -> `UNMAPPED`):

| Shard | Funcs Total | Funcs `SPEC_READY` | Funcs `UNMAPPED` | Strings Total | Strings `SPEC_READY` | Strings `UNMAPPED` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| C1A | 18 | 18 | 0 | 7 | 6 | 1 |
| C1B | 65 | 65 | 0 | 79 | 54 | 25 |
| C1C | 533 | 533 | 0 | 171 | 127 | 44 |
| C2A | 98 | 98 | 0 | 20 | 20 | 0 |
| C2B | 245 | 245 | 0 | 20 | 16 | 4 |
| C2C | 20 | 20 | 0 | 1 | 1 | 0 |
| C2D | 331 | 331 | 0 | 62 | 57 | 5 |
| C2E | 277 | 277 | 0 | 36 | 33 | 3 |
| C9R | 10177 | 8106 | 2071 | 1541 | 1185 | 356 |
| **Total** | **11,764** | **9,693** | **2,071** | **1,937** | **1,499** | **438** |

## 6. Verification

```bash
python3 -m tools.research.vcdcodec_dashboard --check --out docs/vcdcodec-map
python3 -m tools.research.render_vcdcodec_status --check
python3 -m tools.research.knowledge_map build && python3 -m tools.research.knowledge_map check
python3 -m unittest tests.test_vcdcodec_phase0 -q
```
