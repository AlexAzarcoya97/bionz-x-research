# E8153. Stock preview and recording publish different IIF0 stream descriptors

**2026-12-02, ILCE-6400 v2.00, offline.** The original mode builder selects sensor row 9 for public mode 3 and row 11 for mode 5. The selected row supplies the public key to a frame packet. A separate firmware worker uses that key to select an immutable IIF stream profile. The hardware consumer reads the resulting RAM buffer and emits 15 then 19 writes to IIF0. Matched MOVIE and idle captures and an independent original-code replay identify this branch of the preview arming sequence. [Prior endpoint observation](8143-dfeout-mode-timing-and-preview-callers.md#iif-stream-tables-and-asynchronous-formatter-updates)

## Identity and observation

The input was the stock ILCE-6400 2.00 updater with ORIL SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and packaged ulogio `a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44`. Both runs used the E8149 QEMU build, synthetic 4 GiB FAT32 card, RF-detect idle and modeled IIF1. Both navigated to XAVC S HD 60p 50M and back to P liveview. One pressed MOVIE and reached red REC. The other received no further control input. The identical menu screenshots have SHA-256 `f1837c85802f7bf4b31432561793a22c9c37984cad3fc53df0c0588ee869fd9e`. Their pre-input liveview screens had different overlay phases. The earlier independent matched pair also established byte-identical pre-input screens. No physical device was accessed.

The first observer recorded every original ORIL store beginning inside `[0x641d6b24, 0x641d6bac)` and all 34 words at the consuming calls. The PC range was `[0x635c6000, 0x63dd0000)`. The local callback also recorded live LR and SP with QEMU's read-only memory-callback flag. The published watch works with the unmodified public observer for the address, value, CPU and call-argument comparisons.

| First 11.500 s after input or idle marker | Descriptor updates | Consumer observations at each of the two loop calls |
|---|---|---|
| Idle | 34 preview publications on CPU 0 | All 34 on CPU 3 equal the preceding preview descriptor |
| MOVIE | 3 preview then 25 REC publications on CPU 2 | CPU 3 consumes the same 3 preview and 25 REC descriptors |

The MOVIE marker was at host-monotonic 938591.876040875 s. The first complete REC publication was at +4.940219 s, and the IIF process saw its 34 words at +4.940274 s. Native channel-3 start followed at +5.026576 s. The idle marker was 938590.510676291 s. Every full trace publication matched a unique 136-byte slice of original ORIL, including the early startup profile. There were 109 complete publications in MOVIE and 115 in idle. Every observed IIF process entry and both consuming loop calls read all 34 words from the most recent complete publication.

| Profile | Immutable address of first stream word | 34-word descriptor SHA-256 | Ordered 34 hardware writes SHA-256 |
|---|---|---|---|
| Early startup | 0x63e04454 | `882ea19e419105766c3199dad42ef4e4c84437823f21fe6041ae98c5002d60b0` | `1cb863d38e586eb613c6428b0bbb000d33ada2f453bb51cd8d1fb85403da8a2f` |
| P preview | 0x63e01514 | `49eb5a1724bbdb582673ac170429c084ab415731ff29d510c6918fc73b7303bc` | `da64018b78bb52c28d0a701bf2b3e36188073f189cd3ab78e7f845d4d0343237` |
| 60p REC | 0x63e02f54 | `960cf8956c67fefca3187f6b305d936fa83dcab2111418cf7cda71517561c960` | `bbb7a3c1a4e5015ef496943b3bc7b60e0c33ea6e82f4b485fb327e9716d89018` |

Descriptor hashes use 34 little-endian 32-bit words. Hardware hashes use consecutive little-endian 32-bit PC, address and value triples. An independently recorded E8143 full-MMIO trace has exactly these hardware hashes in all 13 startup, 57 preview and 21 REC bursts, with zero ungrouped stores. Between preview and REC, nine of the 34 stream values change. At 0xf3120320, for example, the hardware sees 0x02010342 and then 0x0201048a.

## Original control and data flow

1. Original 0x638a6954 receives the public mode and destination 0x643519f4. In the 60p follow-up, it receives mode 5 at +2.574351 s with LR 0x6392342f. Through 0x638a699c → 0x6378d524 → slot +0x2c = 0x63cde25a, it looks up the sensor row. Slot +0x18 at 0x63cde2f8 returns a 0x78-byte record from the row array at 0x641e4ae8. Source 0x641e4f20 is row 9 and starts with 3. Source 0x641e5010 is row 11 and starts with 5. CPU stores from the original ARM copy at 0x63cde302 place this record at 0x64351a24, packet +0x30. Mode 5 first reaches that word at +2.574454 s.
2. The frame publisher loads the selected slot through 0x63921ccc. With the observed slot 0x6434ca54, its +8 points to 0x64351898. Original 0x638f7a58 copies 0x144 bytes from 0x643519f4 into request 0x64341244. Its +0x30 is the public key. The recording also uses 0x63d3b728 to copy populated packets among additional ring slots. In the request follow-up's 11.500 s window this request receives 3 primary copies and 23 copies from two sibling slots.
3. At 0x63cbc526, the stream producer builds a selector record from the request and a zero subindex. It calls 0x63cbdd32 → 0x63762f60. Public key 3 returns the immutable row at 0x63e0140c; key 5 returns 0x63e02e4c. Original 0x63cbdbfa copies 0x438 bytes from row +0x108 into the shared descriptor at 0x641d6b24. The 34 observed words are the prefix. The private copy-entry predicate independently captures the exact ARM entry arguments and LR 0x63cbdc0f, following 0x63cbdc0a. The next saved returns are 0x63cbdd43, 0x63cbc55b and 0x63cbca25. The call-entry follow-up observes 3 preview and 27 REC copies in its own 11.500 s window.
4. The separate IIF worker loads the descriptor from controller 0x641d660c +0x8c. The original call at 0x63cbc014 invokes 0x6375a3f4. Its two direct calls at 0x6375a456 and 0x6375a462 reach the 15-word and 19-word stream loops. Their store PCs are 0x63762558 and 0x63762ac6. All 34 ordered triples agree with the original-code replay in each tested mode.

The ALU and virtual calls within each arm above execute from original firmware bytes. The time values come from separate QEMU boots where indicated. This establishes continuity through matched source bytes, destination words and original callsites. Other concurrent writer families and physical frame acceptance remain separate research questions.

## Reproduction and retained traces

Use the packaged-boot procedure with `MODE=movie60 WATCH_SCOPE=iif-stream` and then `MODE=movie60-idle WATCH_SCOPE=iif-stream`. The two invocations use separate output directories and new simulated media. The watch file has SHA-256 `61a0abf4b6cb9ad13f9cf8db77270cfe6a10cc59e3076cf0d3b3076a2e4329fe`. For each store burst beginning at 0x641d6b24, require the next 34 destinations to ascend by four bytes, hash their values, and compare them with all 34 words read by the next `iif_process`, `iif_a_call` and `iif_b_call`. [E8149 recipe](8149-dfeout-stock-mode-trace-recipe.md) · [Watch file](../../emulators/qemu-a6400/tools/dfeout-iif-stream-watch.txt)

To inspect upstream source addresses with the same passive observer, probes at the original callsites below provide addresses and contents without intercepting the shared copy implementation. Use a fresh watch scope and record its hash for each run. Keep the 60p controls and post-marker interval above.

| Watch line | Observation |
|---|---|
| `638a6954 mode_builder - 0` | Public mode r0, packet r3 and caller LR |
| `63cde302 sensor_export r1 30` | r0 destination and all 0x78 source bytes; row ordinal r6 |
| `638f7a58 frame_copy r1 13` | 0x144-byte transfer, with public key at source word 12 |
| `63d3b728 ring_copy r1 13` | Ring-to-ring request transfers |
| `63cbc526 stream_producer r1 40` and `63762f60 selector r0 4` | Original input request and selector record |
| `63cbdc0a stream_copy r1 34` | Original immutable source, live destination and length |
| `WSTORE 64351a24 64351a28 635c6000 63dd0000` | First word of mode-builder publication; use one WSTORE line per watch |
| `WSTORE 64341274 64341278 635c6000 63dd0000` | Public key in one observed request ring slot |

The local primary trace hashes are `0e74c1cf6da82f37b7835ae8b5b8bed6fc214f6809c9dc784537f18b4cfae81d` for MOVIE and `2042c03c8cf695cb6136f5f4b07ee8cde0c9d2cf3f380f9536d98bae36474282` for idle. Both are under `artifacts/analysis/dfeout-preview-census/handoff-iif-source/`. The immutable-copy, request-key and sensor-export follow-up traces have SHA-256 `66196100e03850c48d125c975d19834c1ff3c25b743dc7778ae237690360a765`, `95de3d1069eeb4c5c1e243c3473def9c877e500762c3f3cfb559116696ed7d43` and `c5039dfefbf05430a87ae99a9411fec509055787ea55ab4a90b8c555a8ab31e2`. These follow-ups applied a local copy-entry predicate to original 0x63ab8098: destination ≤ watched word < destination + size, using unsigned 64-bit arithmetic for the end; LR, SP and 80 bounded stack words were read only on a match. An exploratory run's broad WSTORE bounds excluded the active-packet word. The final sensor-export capture used the corrected four-byte interval shown above.

Run the native regression from the repository root:

```sh
python -m unittest -v tests.test_dfeout_iif_stream_publication
```

The test executes the mode builder to 0x638a69a0, the selected frame transfer to 0x638f7a5c, the complete stream-profile producer and the separate original consumer through both loop returns at 0x6375a466. The initialized original sensor object graph supplies both immutable sensor records. The test seeds observed controller pointers and re-enters each separately scheduled worker with its measured context. Public mode alone distinguishes the two positive cases. An unsupported request leaves the previous stream intact. The replay has zero service callbacks and zero external stubs at the tested intervals. [Native regression](../../tests/test_dfeout_iif_stream_publication.py)
