# E0845 — av-cam `YC_PIN` token scan across stock images and caller traces

- **Date:** 2026-12-06
- **Target:** every distinct stock `av-cam.bin` present in the checkout: ILCE-6400 v2.00 (three byte-identical copies), ZV-E10, and ILCE-7C v2.03. Canonical image 16,674,456 B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat `ORIL` at base `0x635c6000`.
- **Method:** static byte scan of the stock images plus lookup in the shared av-cam index `artifacts/analysis/avcam-map/avcam_map.sqlite` (SHA-256 `57e38301bedf2c310ddd433270e36e3c5f1af63fb8fc00a81c4ac6080057085c`, built from the canonical image). Read-only; no code execution, no camera contact, no emulator run.
- **Labels:** [C] read from bytes or index rows, [I] inference.

## Question

Frontier F03 asks whether any stock `av-cam.bin` contains `YC_PIN`, and, if it does, which functions reference it. `docs/SPICA_RESEARCH_MAP.md` previously stated that the token had no hit in any evidence record or in the av-cam string table and was therefore one `UNMAPPED` item with no address.

## Result

- **The token is present in every distinct stock image examined.** It is not absent, and the earlier "no hit" statement is false for these bytes.
- The scan used 15 exact case variants (`YC_PIN`, `yc_pin`, `_YC_PIN`, `YC_PIN_`, `YCPIN`, `YC PIN`, `YC Pin`, `yc pin`, `YCPin`, and the unused variants) plus a near-token rule: a printable run containing `yc[^A-Za-z0-9]{0,4}pin`, case-insensitive.
- Exact-pattern counts overlap (`_YC_PIN` and `YC_PIN_` both contain `YC_PIN`), so the per-pattern sum is not a distinct-site count. The near-run count is the number of distinct printable runs.

| Image | SHA-256 prefix | Size | Exact pattern occurrences | Distinct near-token runs |
| --- | --- | --- | --- | --- |
| ILCE-6400 v2.00 (3 identical copies) | `90d515cf` | 16,674,456 | 67 | 78 |
| ZV-E10 | `48db9510` | 17,410,440 | 69 | 82 |
| ILCE-7C v2.03 | `0c77df57` | 17,398,676 | 69 | 82 |

The three ILCE-6400 copies are the two extracted-firmware paths and the QEMU data copy; they share one SHA-256, so their counts are reported once. The ZV-E10 and ILCE-7C images add one `yc_pin` and one `YCPIN` occurrence each relative to the ILCE-6400.

- **Two clusters are visible in the ILCE-6400 strings.** [C]
  - Encoder / stream control: `CdYCPinSender`, `CdYCPinSender::SendYCPin()`, `STATE_YC_PIN_WAITING`, `STATE_YC_PIN_WAITING_ON_HS`, `dec/sfmc_dec_yc_pin.cpp`, `ApiYcPinBase`/`ApiYcPinIBase`/`ApiYcPinIOBase`/`ApiYcPinNoBase`/`ApiYcPinOBase`, and the tcub message types `YcPinPropertySelector`, `YcPinPropertyValidator`, `YcPinSendMsgHandler`.
  - VDF display path: `VDF_YC_PIN_INDEX`, `VphUpdateYuvCall`, `VphUpdateYuvCallParallax`, `vph_update_yuv_prm_gen`, `VdfDisplayCmdSetLineOutPin.cpp`, `VdfDisplayCmdSetPanelOutPin.cpp`.
- **Caller traces for every string that has a `string_ref` row** [C]:

| String (VA) | Referencing function (size) | Callers of that function |
| --- | --- | --- |
| `STATE_YC_PIN_WAITING` (`0x63eb9557`) | `0x6369ffcc` (1,272 B) | `0x636a04c4`, `0x636a1224` |
| `STATE_YC_PIN_WAITING_ON_HS` (`0x63eb9579`) | `0x6369ee70` (404 B) | `0x636a0f18` (which itself has no callers); also referenced by `0x6369ffcc` and `0x636a0f18` |
| `void CdYCPinSender::SendYCPin()` (`0x63ea301a`) | `0x636325e0` (1,076 B) | none |
| `dec/sfmc_dec_yc_pin.cpp` (`0x63eaf488`) | `0x63670214` (1,060 B) | none |
| `ApiYcPinNoBase.cpp` (`0x63ec849b`) | `0x636a9900` (240 B) | `0x63c656d6` (82 B), which has seven callers (`0x636a5d4c`, `0x63c58cd0`, `0x63c59564`, `0x63c5b378`, `0x63c5bac8`, `0x63c62bfa`, `0x63c63730`) |
| `VdfDisplayCmdSetLineOutPin.cpp` (`0x63ed8f30`) | `0x63700f74` (712 B), `0x63701280` (778 B) | none for either |
| `VdfDisplayCmdSetPanelOutPin.cpp` (`0x63ed90bb`) | `0x63701ef8` (768 B), `0x637023c8` (522 B) | none for either |
| `VphUpdateYuvCallParallax` (`0x63ee0121`) | `0x63714630` (524 B) | `0x637212a4` |
| `vph_update_yuv_prm_gen` (`0x63ee0200`) | `0x63714040` (1,520 B) | `0x63714630`, `0x6371483c` |
| `VphUpdateYuvCall` (`0x63ee02ad`) | `0x6371483c` (1,334 B) | `0x6370c2fa`, `0x6370c86a`, `0x6370f0f2`, `0x6370f8c6`, `0x6370fe76`, `0x63710392` (two call sites) |

- **Strings with no `string_ref` row:** `SFD_YC_PIN` (`0x63eaf4eb`), `[SYS]SetYcPinV` (`0x63e93514`), `16ProcMsgSendYcPin` (`0x63e96b27`), the typeinfo name `13CdYCPinSender` (`0x63ea300a`), and the RTTI/tcub typeinfo names at `0x63eccec8..0x63eccf29` and `0x63ed5f76..0x63ed6b31`. A missing row means no statically encoded literal reference was indexed; it does not prove the string is unused, because dispatch through vtables, message tables, or computed addresses is not represented in `string_ref`.
- **Not found in the checkout:** stock av-cam images for the ILCE-7RM4A and ILCE-7M3 4.04. They are absent, not scanned clean. No `firmware/extracted_*` tree for either body exists in this checkout.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Canonical image | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, 16,674,456 B, `90d515cf…` |
| ZV-E10 image | `firmware/extracted_zv1/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, 17,410,440 B, `48db9510…` |
| ILCE-7C 2.03 image | `artifacts/a7c-203-inputs/av-cam.bin`, 17,398,676 B, `0c77df57…` |
| Index | `artifacts/analysis/avcam-map/avcam_map.sqlite`, `57e38301…` |
| Harness | `artifacts/tests/spica-yc-pin-scan-2026-12-06/scan_yc_pin.py`, SHA-256 `19eef4d4b42968871b800211ba86df33ebd274f85739b9df5cff8f0040c14eb2` |
| Receipt | `artifacts/tests/spica-yc-pin-scan-2026-12-06/receipt.json`, SHA-256 `b2a463b32223e2097939904968bb2d99e3ee1ed53cd4a7a648b6f9d5d59ff34e` |
| Inventory | `artifacts/tests/spica-yc-pin-scan-2026-12-06/inventory.txt`, SHA-256 `9b11b016c6851a61ecfb39655969aaa4bd3a951566191e955f0e2a7132905902` |
| Python | `/Users/taylptrsn/bionz-x-research/venv/bin/python` (Capstone 5.0.7 and Unicorn 2.1.4 environment; only file reads and SQLite queries were used) |

## Instructions and policy

- Every address is an original Thumb-2 address in the stock image. The harness reads bytes, decodes printable runs, and computes string VAs and relative literal targets; it embeds no firmware bytes in its output.
- The `string_ref` and `call_edge` rows are the index's own static BL/literal scan of the same image. No synthetic caller, no emulated return, and no obtained-by-execution edge is cited.
- The scan does not write to the image, the index, or any camera interface.

## Assumptions

- [I] The two clusters are functional groupings inferred from Sony's own symbol names; the strings do not by themselves establish data flow between the encoder path and the VDF path.
- [C] The index's function sizes and caller edges are accepted as its static decode of this image. A function with zero callers may still be reached through a vtable, a message table, or an indirect branch.
- [C] Byte-identical copies are not rescanned per copy; one SHA-256 covers all three ILCE-6400 paths.

## Boundary and failure modes

- The token's presence is established; **its meaning is not.** No record yet shows that `YC_PIN` is the 3:2 Open Gate carrier, a register name, a message field, or a handoff direction. The strings name encoder and display-path symbols, not a SPICA/CCNR register.
- Near-token runs include long printable blobs whose `Yc::PIN` or `ycpin` substring may be incidental; the near list is candidate material, not a list of distinct identifiers.
- Zero-`string_ref` strings and the zero-caller functions are boundaries, not negatives. Resolving them requires following message registration, vtables, or indirect dispatch, which this scan does not do.
- The ILCE-7RM4A and ILCE-7M3 4.04 images are absent from the checkout; no claim is made about them.

## Repeatability

The harness was run twice. Both runs produced a byte-identical `receipt.json` (`b2a463b3…`), so the counts, VAs, and near-run locations are deterministic for the pinned image. The command is:

```text
venv/bin/python artifacts/tests/spica-yc-pin-scan-2026-12-06/scan_yc_pin.py
```

## Next boundary

Establish whether any `YC_PIN` path reaches the 4K Open Gate geometry or a SPICA/CCNR register. The next static step is to follow the message and vtable registration behind `VphUpdateYuvCall` / `VdfDisplayCmdSet*` and the tcub `YcPinSendMsgHandler`, then compare any resulting mode word with the 4K descriptor boundary in E0846. A stock ILCE-7RM4A or ILCE-7M3 4.04 image would extend the scan to the bodies the backlog names.
