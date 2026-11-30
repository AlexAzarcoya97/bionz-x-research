"""Fail-closed reference model of the ILCE-6700 CP-side PCIe DMAC (0xF6780000).

Python twin of the opt-in ``cp-dmac-model`` MemoryRegionOps in
``emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`` and of the E9239 contract
(``docs/evidence/9239-a6700-cp-dmac.md``): the measured register file (rules
C1-C16) and the section 7.4 command-list executor, without QEMU and without a
guest image, so every refusal path is unit-testable. Labels follow E9239:
[O] facts come from the ``cpapp-b.bin`` census; model choices the firmware does
not measure are [A] and say so below.

Register file (word offsets from 0xF6780000, little-endian):

=====================  ======================================================
word                   semantics
=====================  ======================================================
+0x010 / +0x030        issue (doorbell) bank A / bank B; the written value is
                       the queue number q and executes the bank's list now
+0x04C / +0x0A0        status bank A / bank B (read-only): bit q = done,
                       bit 16+q = abort
+0x058 / +0x0AC        write-1-to-clear of the bank's status; clears exactly
                       the written bits and is never stored
+0x128+4q / +0x168+4q  per-queue kick, q = 0..7; a write of 1 latches "armed"
                       and never starts a transfer by itself
+0x200+0x200q /        0x100-byte slot block per queue, q = 0..7: +0x00 control
+0x300+0x200q          (list mode is 0x300 and the guest writes it last),
                       +0x1C/+0x20 the 64-bit llp (the list address in CP DRAM)
other words            unmodelled: reads return 0 and writes change nothing,
                       each (word, direction) logged once
=====================  ======================================================

A completion sets bit q, a refused list sets bit 16+q (never a partial copy),
and both assert the INTID 403 level line; the line deasserts when both status
words are zero. Peer operands (high word 8, ``0x8_03F8xxxx``, idx = 0..3)
resolve into a separate 512 KiB model-internal shadow that is not guest memory,
so no list can loop back into guest DRAM, and a bank-B destination that
overlaps guest-owned structures (the ring pages, the list buffer, the DMAC
tables, the link flags) is refused. The engine enable/mask/ll-error words are
absent from the E9239 census and no enable gate is invented (C14); the E9246
receipts measured cpapp's own PCIDMA_INIT tail writing them once at init, which
the model refuses without state change - the reached path never reads them
back.
"""
from __future__ import annotations

DMAC_BASE = 0xF6780000
# [O] The measured register set: the q = 7 slot blocks end at +0x11FF, so the
# file is 0x1200 words-wide even though the pre-model window was 4 KiB.
WINDOW = 0x1200
NQUEUE = 8               # [O] init, ISR and dump all bound the queues at 8
SLOT_WORDS = 0x100 // 4
SLOT_STRIDE = 0x200

ISSUE = (0x010, 0x030)   # bank A, bank B
STATUS = (0x04C, 0x0A0)
CLEAR = (0x058, 0x0AC)
KICK = (0x128, 0x168)
SLOT = (0x200, 0x300)

CONTROL_LIST = 0x300     # [O] list mode; control == 8 is the unused inline form
KIND_COPY = 1            # [O] kinds 1 and 9 copy, 6 is the stop/link element
KIND_LAST_COPY = 9
KIND_STOP = 6
LIST_STRIDE = 0x18
LIST_CAP = 64            # [A] defensive: the firmware produces at most 4 entries

LOCAL_SIZE = 0x10000000  # [O] cp.dram [0, 0x10000000)
MAX_LEN = 0x100000       # [O] the AP payload bound (E9215 section 3.2)

PEER_HI = 8              # [O] every peer operand carries the high word 8
PEER_LOW = 0x03F80000    # [O] 0x8_03F80000 + idx<<17, idx = 0..3
PEER_PAGES = 4
PEER_SIZE = PEER_PAGES * 0x20000

INTID = 403              # [O] level, core 0; GIC input line 403 - 32
BANKS = ("A", "B")

# [O]/C10+C16: guest-owned structures a peer-supplied bank-B destination may
# never touch. The ring pages include their indices/flags; the context range
# covers the ring contexts, the send contexts and the DMAC status table
# (0x016ADE20 + 0x420 = 0x016AE240); the link-flag block covers the wait
# object 0x019CA558, the submit lock 0x019CA564, the doorbell shadows, the
# snd_init_done byte and the send-context base word.
PROTECTED = (
    (0x03F80000, 0x00080000, "ring pages"),
    (0x011DFA00, 0x60, "command-list buffer"),
    (0x011A729C, 0x19C, "DMAC config/context"),
    (0x016ADE20, 0x420, "ring/send contexts and DMAC status table"),
    (0x019CA558, 0x20, "link flags"),
)

PEER_SLOT0 = 0x803F80020  # peer LOW window slot 0, idx 0 (E9239 section 5.1)


class GuestMemory:
    """Sparse little-endian byte memory over ``[0, size)``, 4 KiB pages."""

    PAGE = 0x1000

    def __init__(self, size: int = LOCAL_SIZE) -> None:
        self.size = size
        self._pages: dict[int, bytearray] = {}

    def _page(self, addr: int) -> bytearray:
        page = self._pages.get(addr // self.PAGE)
        if page is None:
            page = self._pages[addr // self.PAGE] = bytearray(self.PAGE)
        return page

    def _check(self, addr: int, length: int) -> None:
        if addr < 0 or length < 0 or length > self.size - addr:
            raise ValueError(
                f"guest memory access 0x{addr:x}+0x{length:x} is outside "
                f"[0, 0x{self.size:x})")

    def read(self, addr: int, length: int) -> bytes:
        self._check(addr, length)
        out = bytearray()
        while length:
            page = self._page(addr)
            off = addr % self.PAGE
            take = min(length, self.PAGE - off)
            out += page[off:off + take]
            addr += take
            length -= take
        return bytes(out)

    def write(self, addr: int, data: bytes) -> None:
        self._check(addr, len(data))
        while data:
            page = self._page(addr)
            off = addr % self.PAGE
            take = min(len(data), self.PAGE - off)
            page[off:off + take] = data[:take]
            addr += take
            data = data[take:]


def write_list(mem: GuestMemory, base: int,
               entries: list[tuple[int, int, int, int]]) -> None:
    """Write a command list: ``{kind, len, src, dst}`` entries, 0x18 stride."""
    for i, (kind, length, src, dst) in enumerate(entries):
        mem.write(base + LIST_STRIDE * i,
                  kind.to_bytes(4, "little") + length.to_bytes(4, "little")
                  + src.to_bytes(8, "little") + dst.to_bytes(8, "little"))


def program(model: "CpDmacModel", bank: int, q: int, llp: int) -> None:
    """Program a slot exactly as the guest does (E9239 sections 7.1/7.2).

    Kick first, then the 64-bit llp as one 8-byte store (the guest's ``strd``
    at slot +0x1C), then the control word 0x300 last. Nothing executes here:
    the transfer starts only on the issue write.
    """
    model.write(KICK[bank] + 4 * q, 1)
    model.write(SLOT[bank] + SLOT_STRIDE * q + 0x1C, llp, size=8)
    model.write(SLOT[bank] + SLOT_STRIDE * q + 0x00, CONTROL_LIST)


class CpDmacModel:
    """The E9239 register file and section 7.4 executor as testable state."""

    def __init__(self, local: GuestMemory | None = None) -> None:
        self.local = local if local is not None else GuestMemory()
        self.peer = bytearray(PEER_SIZE)   # model-internal, never guest-mapped
        self.status = [0, 0]               # bank A, bank B: bit q done, 16+q abort
        self.armed = [[False] * NQUEUE for _ in range(2)]
        self.slot = [[bytearray(SLOT_WORDS * 4) for _ in range(NQUEUE)]
                     for _ in range(2)]
        self.irq_level = False
        self.log: list[str] = []
        self._seen: set[tuple[int, bool]] = set()

    # ------------------------------------------------------------- logging
    def _say(self, line: str) -> None:
        self.log.append(line)

    def _first(self, off: int, is_write: bool) -> bool:
        key = (off, is_write)
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    # ------------------------------------------------------ register access
    def read(self, off: int, size: int = 4) -> int:
        """Read at a byte offset inside the measured window."""
        if size == 4 and off % 4 == 0:
            return self._word_read(off)
        if size == 8 and off % 4 == 0:
            return self._word_read(off) | self._word_read(off + 4) << 32
        if self._first(off, False):
            self._say(f"refused read +0x{off:03x} size {size}: "
                      "not an aligned 4/8-byte word -> 0")
        return 0

    def write(self, off: int, value: int, size: int = 4) -> None:
        """Write at a byte offset inside the measured window."""
        if size == 4 and off % 4 == 0:
            self._word_write(off, value & 0xFFFFFFFF)
            return
        if size == 8 and off % 4 == 0:
            self._word_write(off, value & 0xFFFFFFFF)
            self._word_write(off + 4, (value >> 32) & 0xFFFFFFFF)
            return
        if self._first(off, True):
            self._say(f"refused write +0x{off:03x} size {size} "
                      f"val 0x{value:x}: not an aligned 4/8-byte word")

    def _slot_word(self, off: int) -> tuple[int, int, int]:
        """(bank, queue, word index) of a slot-block word offset."""
        block = (off - SLOT[0]) >> 8
        return block & 1, block >> 1, (off & 0xFF) >> 2

    def _slot_u32(self, bank: int, q: int, byte_off: int) -> int:
        idx = byte_off >> 2
        return int.from_bytes(self.slot[bank][q][idx * 4:idx * 4 + 4], "little")

    def _word_read(self, off: int) -> int:
        if off in STATUS:
            return self.status[STATUS.index(off)]
        for bank, base in enumerate(KICK):
            if base <= off < base + 4 * NQUEUE:
                return 1 if self.armed[bank][(off - base) >> 2] else 0
        if SLOT[0] <= off < WINDOW:
            bank, q, idx = self._slot_word(off)
            return int.from_bytes(self.slot[bank][q][idx * 4:idx * 4 + 4],
                                   "little")
        if self._first(off, False):
            self._say(f"read of unmodelled word +0x{off:03x} -> 0 (logged once)")
        return 0

    def _word_write(self, off: int, value: int) -> None:
        if off in ISSUE:
            self._issue(ISSUE.index(off), value)
            return
        if off in STATUS:
            # [I] The census reads the status words only (E9239 section 2.2);
            # a write is not produced by this firmware and never changes state.
            if self._first(off, True):
                self._say(f"refused write of read-only status word +0x{off:03x} "
                          "(no state change)")
            return
        if off in CLEAR:
            self._clear(CLEAR.index(off), value)
            return
        for bank, base in enumerate(KICK):
            if base <= off < base + 4 * NQUEUE:
                q = (off - base) >> 2
                if value == 1:
                    self.armed[bank][q] = True
                    self._say(f"kick bank {BANKS[bank]} q {q} -> "
                              "armed (no transfer)")
                elif self._first(off, True):
                    self._say(f"refused kick bank {BANKS[bank]} q {q} "
                              f"<- 0x{value:x}: the firmware writes 1 only")
                return
        if SLOT[0] <= off < WINDOW:
            bank, q, idx = self._slot_word(off)
            self.slot[bank][q][idx * 4:idx * 4 + 4] = value.to_bytes(4, "little")
            if idx == 0:
                self._say(f"control bank {BANKS[bank]} q {q} <- "
                          f"0x{value:08x}")
            return
        if self._first(off, True):
            self._say(f"refused write of unmodelled word +0x{off:03x} "
                      f"val 0x{value:x} (no state change)")

    # --------------------------------------------------------- status/line
    def _update_irq(self) -> None:
        self.irq_level = bool(self.status[0] or self.status[1])

    def _clear(self, bank: int, value: int) -> None:
        self.status[bank] &= ~value & 0xFFFFFFFF
        self._update_irq()
        self._say(f"clear bank {BANKS[bank]} <- 0x{value:08x}: status "
                  f"0x{self.status[bank]:08x}, INTID {INTID} line "
                  f"{1 if self.irq_level else 0}")

    # -------------------------------------------------------------- issuing
    def _issue(self, bank: int, q: int) -> None:
        name = BANKS[bank]
        if q >= NQUEUE:
            self._say(f"refused issue bank {name} q {q}: q is outside 0..7 "
                      "(no state change)")
            return
        mask = (1 << q) | (1 << (16 + q))
        if self.status[bank] & mask:
            self._say(f"refused issue bank {name} q {q}: a completion is "
                      "still uncleared (no queueing)")
            return
        if not self.armed[bank][q]:
            self._say(f"refused issue bank {name} q {q}: the queue was never "
                      "kicked (no state change)")
            return
        control = self._slot_u32(bank, q, 0x00)
        if control != CONTROL_LIST:
            self._say(f"refused issue bank {name} q {q}: control "
                      f"0x{control:08x} is not the list form "
                      f"0x{CONTROL_LIST:x} (not half-executed)")
            return
        llp = (self._slot_u32(bank, q, 0x1C)
               | self._slot_u32(bank, q, 0x20) << 32)
        self._say(f"issue bank {name} q {q}")
        self._execute(bank, q, llp)

    # ------------------------------------------------------------- executor
    def _peer_off(self, addr: int, length: int) -> int | None:
        """Resolve a peer operand to a shadow offset; ``None`` refuses it."""
        if (addr >> 32) != PEER_HI:
            return None
        low = addr & 0xFFFFFFFF
        if low < PEER_LOW or low >= PEER_LOW + PEER_SIZE:
            return None
        off = low - PEER_LOW
        if length > PEER_SIZE - off:
            return None
        return off

    def _protected(self, dst: int, length: int) -> str | None:
        for start, rlen, name in PROTECTED:
            if dst < start + rlen and start < dst + length:
                return name
        return None

    def _entry(self, ea: int) -> tuple[int, int, int, int]:
        raw = self.local.read(ea, LIST_STRIDE)
        return (int.from_bytes(raw[0:4], "little"),
                int.from_bytes(raw[4:8], "little"),
                int.from_bytes(raw[8:16], "little"),
                int.from_bytes(raw[16:24], "little"))

    def _plan(self, bank: int, llp: int) -> tuple[list[tuple[int, int, int]], str | None]:
        """Validate the whole list first; a refusal means no copy at all."""
        copies: list[tuple[int, int, int]] = []
        peer_set = (f"the peer page set 0x{PEER_HI:x}_{PEER_LOW:08x}"
                    f"..0x{PEER_HI:x}_{PEER_LOW + PEER_SIZE - 1:08x}")
        for i in range(LIST_CAP + 1):
            if i == LIST_CAP:
                return copies, f"no kind 6/9 terminator within {LIST_CAP} entries"
            ea = llp + LIST_STRIDE * i
            if ea < 0 or ea + LIST_STRIDE > LOCAL_SIZE:
                return copies, f"list entry {i} at 0x{ea:x} is outside CP DRAM"
            kind, length, src, dst = self._entry(ea)
            if kind == KIND_STOP:
                return copies, None
            if kind not in (KIND_COPY, KIND_LAST_COPY):
                return copies, f"entry {i} kind {kind} is not 1, 9 or 6"
            if length == 0 or length > MAX_LEN:
                return copies, (f"entry {i} len 0x{length:x} is 0 or above "
                                f"0x{MAX_LEN:x}")
            if bank == 0:
                if src >= LOCAL_SIZE or length > LOCAL_SIZE - src:
                    return copies, (f"entry {i} src 0x{src:x} is not CP DRAM "
                                    f"[0, 0x{LOCAL_SIZE:x})")
                shadow = self._peer_off(dst, length)
                if shadow is None:
                    return copies, f"entry {i} dst 0x{dst:x} is not {peer_set}"
                copies.append((src, shadow, length))
            else:
                shadow = self._peer_off(src, length)
                if shadow is None:
                    return copies, f"entry {i} src 0x{src:x} is not {peer_set}"
                if dst >= LOCAL_SIZE or length > LOCAL_SIZE - dst:
                    return copies, (f"entry {i} dst 0x{dst:x} is not CP DRAM "
                                    f"[0, 0x{LOCAL_SIZE:x})")
                hit = self._protected(dst, length)
                if hit is not None:
                    return copies, (f"entry {i} dst 0x{dst:x} overlaps the "
                                    f"guest-owned {hit}")
                copies.append((dst, shadow, length))
            if kind == KIND_LAST_COPY:
                return copies, None
        return copies, "unreachable"  # pragma: no cover - the cap ends the loop

    def _execute(self, bank: int, q: int, llp: int) -> None:
        copies, reason = self._plan(bank, llp)
        if reason is not None:
            self.status[bank] |= 1 << (16 + q)
            self._update_irq()
            self._say(f"abort bank {BANKS[bank]} q {q}: {reason}; no copy "
                      f"performed; status 0x{self.status[bank]:08x}, INTID "
                      f"{INTID} line {1 if self.irq_level else 0}")
            return
        total = 0
        for i, (local, shadow, length) in enumerate(copies):
            if bank == 0:
                data = self.local.read(local, length)
                self.peer[shadow:shadow + length] = data
                self._say(f"copy bank A entry {i}: local 0x{local:08x} -> "
                          f"peer shadow 0x{shadow:05x} len 0x{length:x}")
            else:
                data = self.peer[shadow:shadow + length]
                self.local.write(local, data)
                self._say(f"copy bank B entry {i}: peer shadow 0x{shadow:05x} "
                          f"-> local 0x{local:08x} len 0x{length:x}")
            total += length
        self.status[bank] |= 1 << q
        self._update_irq()
        self._say(f"done bank {BANKS[bank]} q {q}: {len(copies)} entries, "
                  f"{total} bytes; status 0x{self.status[bank]:08x}, INTID "
                  f"{INTID} line {1 if self.irq_level else 0}")
