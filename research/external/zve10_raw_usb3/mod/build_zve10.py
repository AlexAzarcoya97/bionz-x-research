"""Build the ZV-E10 RAW export SMOD v2 plugin."""
import hashlib
from pathlib import Path
import subprocess
import sys
import argparse

root = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root))
from mods.mlv2.build_zve10 import GCC, LD, COMMON_THUMB, check_no_abs_relocs, check_disasm

def build_writer(out=None):
    """Link the local still writer without any PC Remote entry or camera patch."""
    out = Path(out) if out else root / ".local/out/zve10-mods/raw_arw_usb3/local"
    out.mkdir(parents=True, exist_ok=True)
    objects = []
    for name in ("still_sink", "transport"):
        obj = out / (name + ".o")
        subprocess.run([GCC, *COMMON_THUMB, "-DARW_SINK_ONLY", "-fpie",
                        "-fvisibility=hidden", "-c", Path(__file__).with_name(name+".c"),
                        "-o", obj], check=True)
        check_no_abs_relocs(obj)
        objects.append(obj)
    elf = out / "StillWriter.elf"
    subprocess.run([LD, "--build-id=none", "-T", root/"mods/mlv2/mod_v2.ld",
                    *objects, "-o", elf], check=True)
    check_disasm(elf)
    return elf

def build():
    lib = (root / ".local/dumps/camera_2025/usr/usr/lib/libObj.so").read_bytes()
    if hashlib.sha256(lib).hexdigest() != "bc0deb2f0e94218752e42ce6f5a3576d7456971eb63fbde705ffbd9b3a7fdeea":
        raise ValueError("Unexpected ZV-E10 libObj build")
    target = 0x06592000 + 0xa1865c
    original = lib[0xa1865c:0xa18668].hex()
    out = root / ".local/out/zve10-mods/raw_arw_usb3"
    out.mkdir(parents=True, exist_ok=True)
    obj, elf, mod = (out / ("RawARWUSB3." + ext) for ext in ("o","elf","mod"))
    subprocess.run([GCC,*COMMON_THUMB,"-fpie","-fvisibility=hidden","-c",
                    Path(__file__).with_name("transport.c"),"-o",obj],check=True)
    check_no_abs_relocs(obj)
    subprocess.run([LD,"--build-id=none","-T",root/"mods/mlv2/mod_v2.ld",
                    obj,"-o",elf],check=True)
    check_disasm(elf,check_helpers=False)
    subprocess.run([sys.executable,"-B","-m","mods.tools.pack_mod_v2","--elf",elf,
                    "--name","RAW USB3 Transport","--on","arw_life","--off","arw_life",
                    "--auto-on",
                    "--hook",f"{target:#x}:{original}:arw_delivery",
                    "--reloc-layout",root/"mods/mlv2/reference_layout_zve10.txt",
                    "--bss","65552","--out",mod],cwd=root,check=True)
    return mod

if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-writer", action="store_true",
                        help="Build standalone ARM writer ELF only (no installable mod)")
    args = parser.parse_args()
    print(build_writer() if args.local_writer else build())
