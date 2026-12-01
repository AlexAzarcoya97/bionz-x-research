# Official Fujifilm LUT verification harness

Offline harness that measures the **user-downloaded official Fujifilm LUT
packs** against our three Fujifilm log code paths and the BIONZ X M1/M2 color
pipeline. It never downloads anything, never writes inside the source archives,
and never commits a LUT.

- Harness: [mods/film_sims/verify_official_luts.py](../mods/film_sims/verify_official_luts.py)
- Tests: [tests/test_verify_official_luts.py](../tests/test_verify_official_luts.py)

## Provenance and license

| Item | Rule |
| :--- | :--- |
| Source | <https://fujifilm-x.com/global/support/download/lut/> (Fujifilm download portal, terms accepted by the user) |
| License | **Personal, noncommercial use only.** Fujifilm retains all rights. |
| Storage | Gitignored `artifacts/external/fujifilm-official-luts/` (decision D-013) |
| Handling | Never committed, never redistributed, never modified; ZIPs are opened read-only and copies go to `<drop>/extracted/` |

The packs are **measurement ground truth only**. Nothing in this repository
ships or re-hosts them.

## Which packs to download (2-3)

1. **Primary** - GFX ETERNA 55 or GFX100 II. Carries ETERNA and the current film
   simulations in F-Log2 / F-Log2 C form.
2. **Cross-check** - one X-series pack (X-H2S, X-T5 or X-M5) so the same
   simulations are measured from a second body generation.
3. **Only if F-Log (first generation) LUTs are missing** - an X-T4 or X-T3 pack.

## Selection rules (recorded, never silent)

Every `.cube` member is either kept or skipped **with a reason string** in the
report; the full member list is written out even when nothing is kept.

| Decision | Reason | Rule |
| :--- | :--- | :--- |
| keep | `33grid-bt709` / `65grid-bt709` | file name carries `33grid` or `65grid` **and** a BT.709 marker (`709`) |
| skip | `17grid` | 17^3 grid: too coarse for accuracy measurement |
| skip | `hlg` | HLG variant: not a BT.709 display transform |
| skip | `wdr` | WDR variant: not a BT.709 display transform |
| skip | `no-grid-marker` | file name carries no `33grid`/`65grid` marker |
| skip | `no-709-marker` | file name carries no BT.709 marker |
| skip | `non-cube-member` | not a `.cube` file |
| skip | `directory-entry` | ZIP directory entry |
| skip | `path-traversal` | member path is absolute or escapes the drop folder |

Selection is deliberately filename based: a 17^3 BT.709 build and a 33^3 one
carry identical headers, so the content cannot decide.

## Stages, each recorded independently

| Stage | What runs | Needs an asset |
| :--- | :--- | :--- |
| `classify` | `lut_core.aces_fuji.detect_fuji_space` on the `#FUJIFILM` / `#Gamma:` / `#Gamut:` header only; a missing or contradictory header is a recorded `FujiSpaceError`, never a guessed space | no |
| `bridge` | `lut_core.aces_fuji.bridge_cube` to S-Gamut3.Cine, `ev = 0.0`, no Kelvin map, with the full route/matrix evidence | no |
| `fit+lint` | `mods.film_sims.lut_bridge.convert_fuji_look` with `waivers=()`: ISP fit plus the M2 five-gate look lint. An unwaived gate failure is recorded with its complete per-gate report | identity-verified `av-cam.bin` |
| `metrics` | 33^3 lattice: reference = bridged cube, application = `simulate_8bit(apply_ycc(...))`; reports `dE76` mean/p95/max, `dE00` mean/p95/max, skin-patch hue error and neutral-axis chroma on the grey ramp | the fitted look |

Preset matching is **report only**: candidate names among the ten shipped
Fujifilm `.bzlook` presets and `film_recipes_3d.RECIPES_3D` keys are matched by
normalised name substring. No preset-vs-LUT delta E is computed here, because
the input-domain equivalence of a photographic recipe and an official log LUT is
unproven.

## Stock tables: identity first, offsets second

`studio_core.load_stock_tables` skips its hash assertion when a path is passed
explicitly, so the harness verifies identity itself on every run:

1. Candidate order: `--avcam PATH`, else the `TargetProfile` paths, else the
   packaged `emulators/qemu-a6400/data/av-cam.bin`.
2. The image SHA-256 is computed and compared with the pinned identity
   (`TargetProfile` pin, or the packaged image's `manifest.json` entry, or
   `--avcam-sha256`). A mismatch, a missing expectation or an unknown digest
   refuses the image; nothing falls back silently.
3. The verified digest selects an evidence-pinned EC/FC offset profile. Offsets
   are not interchangeable between Sony CE Linux releases: the retail 8.2.5.7
   image (`90d515cf...`) stores the photo tables at PA `0x03E3E6CC` /
   `0x03E784F0` ([tools/research/emit_stock_rs_8257.py](../tools/research/emit_stock_rs_8257.py)),
   while the 8.2.6.0 captures use the `TargetProfile` addresses.
4. The **offset sanity gate** decides: both 96-entry curves must be in the
   10-bit code domain, monotone, idempotent under cumulative maximum and
   non-flat, and each stock matrix row must compose at Q10 unity. Any failure
   leaves `fit+lint` and `metrics` `unavailable`, with the exact numbers.
   Curves for the other known profiles are evaluated on the same bytes and
   recorded as non-applicable cross-checks, so the report shows what the wrong
   offsets would have produced.

`emulators/qemu-a6400/data/` is read-only: the harness only reads it.

## How to run

From the repository root, with the repository virtualenv
(`venv/bin/python`, which supplies NumPy; a bare system `python3` has no
scientific stack and fails at import):

```sh
python3 -m mods.film_sims.verify_official_luts --init
python3 -m mods.film_sims.verify_official_luts
python3 -m mods.film_sims.verify_official_luts --avcam emulators/qemu-a6400/data/av-cam.bin
```

Options: `--drop DIR`, `--out-dir DIR`, `--json PATH`, `--markdown PATH`,
`--target KEY`, `--avcam PATH`, `--avcam-sha256 HEX`.

Exit codes: `0` report written (per-file errors live inside it), `2` the drop
folder is missing or holds no `.zip` / `.cube` input - nothing is written and no
report is fabricated.

Verification:

```sh
python3 -m unittest tests.test_verify_official_luts -v
```

## Output

- `artifacts/analysis/fuji-official-luts/report-<UTC>.json` - every stage, every
  member decision, interpreter identity (`sys.executable`, Python, NumPy) and
  the recorded git branch/HEAD.
- `artifacts/analysis/fuji-official-luts/summary-<UTC>.md` - the compact table.
- `<drop>/extracted/<zip-stem>/...` - read-only copies of the kept members.

## Boundaries

- No network access, no camera access, no writes outside `artifacts/`.
- Official LUTs and everything derived from them stay local and gitignored.
- A LUT that fails an M2 gate is a finding: it is reported with its gate report,
  never waived, suppressed or rewritten.
- Missing stock tables are an explicit `unavailable` boundary, never a
  substituted or synthetic table.
