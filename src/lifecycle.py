"""Research prototype for article 2: segment lifecycle after sealing under bounded medium capacity.

Extends the article-1 storage (format H/F/Z, key chain, two-level automaton) with
  * a raw-NAND medium organised in erase blocks (page-program-once, sequential pages, block erase);
  * a circular log over erase blocks; every block starts with a block summary record B;
  * export of closed segments to the trusted party R and an authenticated cumulative acknowledgment
    (ML-DSA-44 signature of R; the device verifies with R's public key only);
  * a persisted acknowledgment watermark (record K, kept in a separate circular area of k blocks and
    programmed lazily, right BEFORE the first erase of a block it covers);
  * reclamation of erase blocks (conservative rule) and overflow policies SAFE / RING;
  * a bounded boot procedure (first page of every block + the head block only) and, as a test oracle,
    a full-scan boot that reads the whole medium.

The code is a research instrument, not production firmware: Python cannot guarantee zeroization.
Crypto (real mode): ML-KEM-768 (kyber-py), HKDF-SHA256 + AES-256-GCM (pyca/cryptography), ML-DSA-44
(dilithium-py).  Fake mode keeps every record length identical but replaces crypto by random bytes; it is
used only for long capacity simulations where nothing is decrypted.
"""
import hashlib, os, struct, zlib, random
from collections import deque

import pqstore_article1 as a1          # article-1 codec and key schedule (unchanged copy)

ERASED = 0xFF
BS_LEN = 1 + 8 + 8 + 8 + 4 + 32 + 4    # 65 bytes: type, bseq, W, last_seg, beta, h_last, crc
K_LEN = 1 + 8 + 32 + 4                 # 45 bytes: type, W, digest of signed ack, crc
M_MAGIC = b"RESUME\x00\x01"
ACK_BLOCKS = 2                          # default size k of the acknowledgment area


def ack_blocks_for(B, NP):
    """Area size used for real media: k = max(2, ceil(B/(NP+1))), so that k*NP >= B_L."""
    return max(2, -(-B // (NP + 1)))


def log_blocks(m):
    """Number of blocks used by the circular log (the rest is the acknowledgment area)."""
    return m.B - m.ack_k


def ack_area_blocks(m):
    return list(range(m.B - m.ack_k, m.B))


def _page_erased(data):
    return all(x == ERASED for x in data)


def read_ack_area_full(m):
    """Reference reading of the area (oracle): every page of every area block; W = max valid ACK."""
    W = 0
    for b in ack_area_blocks(m):
        for p in range(m.NP):
            k = dec_k(m.read(b, p), 0)
            if k is not None:
                W = max(W, k["W"])
    return W


def read_ack_area(m, mutant=()):
    """Bounded reading of the circular acknowledgment area (k blocks, one ACK per page, pages of a block
    programmed in order, blocks reused in cyclic order, so W grows along the area).
    1) first page of every area block (k reads); the active block is the one whose first page holds the
       largest valid W (no valid first page: the first non-erased block, else block 0);
    2) binary search for the last non-erased page of the active block (ceil(log2 NP)+1 reads);
    3) backwards from that page to the first valid ACK (torn pages are skipped; one read per torn page).
    Returns (W, active block, next free page, reads).  Seeded defect pick_first: active = first block
    with a valid first page."""
    r0 = m.reads
    area = ack_area_blocks(m)
    first = {}
    for b in area:
        data = m.read(b, 0)
        first[b] = (dec_k(data, 0), _page_erased(data))
    valid = [b for b in area if first[b][0] is not None]
    if valid:
        active = valid[0] if "pick_first" in mutant else max(valid, key=lambda b: first[b][0]["W"])
    else:
        nonerased = [b for b in area if not first[b][1]]
        active = nonerased[0] if nonerased else area[0]
    if first[active][1]:
        return 0, active, 0, m.reads - r0
    lo, hi = 0, m.NP - 1                                  # page lo is non-erased; find the last one
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _page_erased(m.read(active, mid)):
            hi = mid - 1
        else:
            lo = mid
    last = lo
    W = 0
    for p in range(last, -1, -1):
        k = first[active][0] if p == 0 else dec_k(m.read(active, p), 0)
        if k is not None:
            W = k["W"]
            break
    return W, active, last + 1, m.reads - r0
M_LEN = 1 + 8 + 8 + 4 + 4               # 25 bytes: type, magic, beta, page index, crc  (resume marker)

h, crc = a1.h, a1.crc


# ============================================================================ medium
class NandMedium:
    """Raw NAND model: B blocks x NP pages x P bytes.  A page can be programmed once after erase,
    pages of a block are programmed in increasing order, erase resets the whole block to 0xFF.
    Every primitive operation calls `hook(kind, info)` so that tests can take crash snapshots.
    `reads` counts page reads (boot cost metric)."""

    def __init__(self, B=8, NP=8, P=512, ack_k=2):
        self.B, self.NP, self.P = B, NP, P
        self.ack_k = ack_k                                 # blocks of the acknowledgment area (firmware config)
        self.E = NP * P
        self.pages = [[None] * NP for _ in range(B)]      # None == erased
        self.erase_count = [0] * B
        self.reads = 0
        self.hook = None

    # --- primitive operations
    def program(self, b, p, data):
        assert len(data) == self.P
        if self.pages[b][p] is not None:
            raise RuntimeError(f"program of non-erased page {b}:{p}")
        if p > 0 and self.pages[b][p - 1] is None:
            raise RuntimeError(f"out-of-order program {b}:{p}")
        self.pages[b][p] = bytes(data)
        if self.hook:
            self.hook("program", (b, p, bytes(data)))

    def erase(self, b):
        if self.hook:
            self.hook("erase_begin", b)
        self.pages[b] = [None] * self.NP
        self.erase_count[b] += 1
        if self.hook:
            self.hook("erase_end", b)

    def read(self, b, p):
        self.reads += 1
        d = self.pages[b][p]
        return bytes([ERASED]) * self.P if d is None else d

    # --- helpers for tests
    def block_bytes(self, b):
        return b"".join(self.read(b, p) for p in range(self.NP))

    def snapshot(self):
        return [list(blk) for blk in self.pages]

    @classmethod
    def from_snapshot(cls, snap, B, NP, P, ack_k=2):
        m = cls(len(snap), NP, P, ack_k)
        m.pages = [list(blk) for blk in snap]
        return m


# ============================================================================ records
def enc_bs(bseq, W, last_seg, beta, h_last):
    body = b"B" + struct.pack("<QQQI", bseq, W, last_seg, beta) + h_last
    return body + crc(body)


def dec_bs(buf, off=0):
    rec = buf[off:off + BS_LEN]
    if len(rec) < BS_LEN or rec[:1] != b"B" or crc(rec[:-4]) != rec[-4:]:
        return None
    bseq, W, last_seg, beta = struct.unpack("<QQQI", rec[1:29])
    return dict(bseq=bseq, W=W, last_seg=last_seg, beta=beta, h_last=rec[29:61], len=BS_LEN)


def enc_k(W, digest):
    body = b"K" + struct.pack("<Q", W) + digest
    return body + crc(body)


def dec_k(buf, off):
    rec = buf[off:off + K_LEN]
    if len(rec) < K_LEN or rec[:1] != b"K" or crc(rec[:-4]) != rec[-4:]:
        return None
    return dict(W=struct.unpack("<Q", rec[1:9])[0], digest=rec[9:41], len=K_LEN, raw=bytes(rec))


def enc_m(beta, page):
    body = b"M" + M_MAGIC + struct.pack("<QI", beta, page)
    return body + crc(body)


def dec_m(buf, off):
    rec = buf[off:off + M_LEN]
    if len(rec) < M_LEN or rec[:1] != b"M" or rec[1:9] != M_MAGIC or crc(rec[:-4]) != rec[-4:]:
        return None
    beta, page = struct.unpack("<QI", rec[9:21])
    return dict(beta=beta, page=page, len=M_LEN, raw=bytes(rec))


def _resync(buf, p, P):
    """After an invalid record at offset p (torn page left by a crash), find the resume marker written
    by the next boot: it starts a later page and names its own page index.  None if there is none."""
    q = p + (P - p % P)
    while q < len(buf):
        if all(x == ERASED for x in buf[q:q + P]):
            return None
        r = dec_m(buf, q)
        if r is not None and r["page"] == q // P:
            return q
        q += P
    return None


def parse_block(buf, P, resync=True):
    """Parse one erase block. Returns (bs, records, end) where records = [(off, kind, rec)] after the
    summary; `end` = offset after the last valid record. Parsing stops at the first invalid record;
    0xFF padding up to the next page boundary (written by a page-medium Sync) is skipped."""
    bs = dec_bs(buf, 0)
    if bs is None:
        return None, [], 0
    out, p, n = [], BS_LEN, len(buf)
    while p < n:
        if buf[p] == ERASED:
            nb = p + (P - p % P) if p % P else p
            if p % P and all(x == ERASED for x in buf[p:nb]):
                p = nb
                continue
            if p % P == 0:
                break                                # erased page: end of written area
            q = _resync(buf, p, P) if resync else None   # padding followed by garbage: torn page
            if q is None:
                break
            p = q
            continue
        t = buf[p:p + 1]
        if t == b"P":
            r = a1.parse_header(buf, p); kind = "H"
        elif t in (b"F", b"Z"):
            r = a1.parse_record(buf, p); kind = t.decode()
        elif t == b"K":
            r = dec_k(buf, p); kind = "K"
        elif t == b"M":
            r = dec_m(buf, p); kind = "M"
        else:
            r = None
        if r is None:
            q = _resync(buf, p, P) if resync else None
            if q is None:
                break
            p = q
            continue
        if kind == "H":
            r = dict(r)
        out.append((p, kind, r))
        p += r["len"]
    return bs, out, p


# ============================================================================ fake crypto (capacity runs)
class FakeKeySchedule:
    """Same interface and output lengths as a1.KeySchedule, no cryptography (capacity simulation only)."""
    def __init__(self, ek, kem_id=2, oracle=None):
        self.ct_len = a1.KEMS[kem_id][2]
        self.oracle = oracle if oracle is not None else []
    def encaps(self):
        return b"\0" * 32, os.urandom(self.ct_len)
    def open_chain(self, K, hH):
        return None
    def encrypt(self, j, M, A):
        return os.urandom(len(M)), os.urandom(16)
    def seal(self, j, payload, A):
        return os.urandom(len(payload)), os.urandom(16)
    def abort(self):
        pass
    def live_chain_keys(self):
        return 0


# ============================================================================ log chain
def log_chain(summ, B, by_position=False):
    """The live log = maximal run of physically consecutive blocks ending at the head (max bseq) whose
    sequence numbers are consecutive.  Stale summaries (blocks from an earlier lap whose erase was
    interrupted) never satisfy this and are treated as free.  Returns [(block, bseq, last_seg)].
    by_position=True is a seeded defect: head = highest block index with a valid summary."""
    if not summ:
        return []
    if by_position:
        hb = max(summ)
    else:
        hb = max(summ, key=lambda b: summ[b]["bseq"])
    chain = [hb]
    while len(chain) < B:
        pb = (chain[-1] - 1) % B
        if pb in summ and summ[pb]["bseq"] == summ[chain[-1]]["bseq"] - 1:
            chain.append(pb)
        else:
            break
    return [(b, summ[b]["bseq"], summ[b]["last_seg"]) for b in reversed(chain)]


# ============================================================================ device
class LDevice:
    """Device D with the lifecycle extension.

    Persistent state lives only on the medium (log of B, H, F, Z, K records); everything else is
    recomputed at boot.  Soft state: list of live blocks, export cache of segment tip hashes."""

    def __init__(self, medium, ek, vk_R, sig_alg=None, policy="SAFE", n_max=8, s=1, delta_max=None,
                 clock=None, kem_id=2, dev=b"D" * 16, oracle=None, fake=False, mutant=None,
                 eager_reclaim=True):
        self.m, self.ek, self.vk_R, self.sig = medium, ek, vk_R, sig_alg
        self.policy, self.n_max, self.s, self.delta_max = policy, n_max, s, delta_max
        self.clock = clock or (lambda: 0)
        self.kem_id, self.dev = kem_id, dev
        self.oracle = oracle if oracle is not None else []
        self.fake = fake
        self.mutant = mutant or set()
        self.eager = eager_reclaim
        self.g_pending, self.guaranteed = [], set()     # test instrumentation (article-1 FR2)
        self.ks = FakeKeySchedule(ek, kem_id) if fake else a1.KeySchedule(ek, kem_id, self.oracle)
        self.hdr_len = a1.H0 + a1.KEMS[kem_id][2]
        self.z_len = a1.Z_LEN
        # statistics
        self.stats = dict(dropped=0, dropped_bytes=0, evicted_blocks=0, evicted_segs=set(), erases=0,
                          forced_syncs=0, syncs=0, acks=0, rejected_acks=0, boot_reads=0, sealed_space=0)
        self.boot()

    # ------------------------------------------------------------------ boot (bounded)
    def boot(self):
        m = self.m
        r0 = m.reads
        summ = {}
        self.BL = log_blocks(m)
        for b in range(self.BL):                          # 1) first page of every log block
            bs = dec_bs(m.read(b, 0), 0)
            if bs is not None:
                summ[b] = bs
        self.live = deque(log_chain(summ, self.BL, by_position="head_by_position" in self.mutant))
        W_area, self.ack_block, self.ack_page, _ = read_ack_area(m, self.mutant)   # 2) acknowledgment area
        self.ack_pending = None
        self.W = 0; self.last_seg = 0; self.beta = 0; self.hprev = b"\0" * 32
        self.cur_block = None; self.cur_page = 0; self.pend = bytearray()
        if self.live:
            hb, hq, _ = self.live[-1]
            hbs = summ[hb]
            self.W, self.last_seg, self.beta, self.hprev = hbs["W"], hbs["last_seg"], hbs["beta"], hbs["h_last"]
            self.W = max(self.W, W_area)
            if "boot_bs_only" not in self.mutant:
                buf = m.block_bytes(hb)                    # 2) head block only (NP reads, incl. page 0 again)
                _, recs, end = parse_block(buf, m.P, resync="no_resume_marker" not in self.mutant)
                for off, kind, r in recs:
                    if kind == "K" and "ack_in_log" in self.mutant:   # v3: ACK records never live in the log
                        self.W = max(self.W, r["W"])
                    elif kind == "H":
                        self.last_seg = max(self.last_seg, r["seg"]); self.beta = max(self.beta, r["boot"])
                    if kind in ("H", "F", "Z"):
                        self.hprev = h(r["raw"])
                # next free page = after the last page that does not read as erased (all 0xFF)
                last_used = max([p for p in range(m.NP) if not _page_erased(buf[p * m.P:(p + 1) * m.P])], default=-1)
                self.cur_block, self.cur_page, self.bseq = hb, last_used + 1, hq
                # torn page after the last valid record: the next record must carry a resume marker,
                # otherwise every parser stops at the torn page and later (guaranteed) records are lost
                hole = any(x != ERASED for x in buf[end:self.cur_page * m.P])
                if hole and self.cur_page < m.NP and "no_resume_marker" not in self.mutant:
                    self.pend = bytearray(enc_m(self.beta + 1, self.cur_page))
                    self.stats["resume_markers"] = 1
            else:
                last_used = max([p for p in range(m.NP) if m.pages[hb][p] is not None], default=-1)
                self.cur_block, self.cur_page, self.bseq = hb, last_used + 1, hq
            # tail blocks already covered by W are dead (their erase may have been interrupted):
            # they are not interpreted and will be erased when the head reaches them
            if "keep_covered_tail" not in self.mutant:
                while len(self.live) >= 2 and self.live[1][2] <= self.W and self.live[0][0] != self.cur_block:
                    self.live.popleft()
        else:
            self.bseq = 0
            self.W = W_area
        self.W_dur = self.W
        self.beta += 1
        self.state = "NO_SEGMENT"
        self.seg = self.last_seg
        self.tip_cache = {}
        self.clean = set()          # soft state: blocks erased in this session and not yet reopened
        self.stats["boot_reads"] = m.reads - r0
        self.boot_view = self.view()
        # garbage / already-covered blocks found at boot are reclaimed lazily when the head reaches them

    def view(self):
        """Boot-relevant state, compared with the full-scan oracle in tests."""
        return dict(head=self.live[-1][0] if self.live else None, tail=self.live[0][0] if self.live else None,
                    order=[b for b, _, _ in self.live], W=self.W, last_seg=self.last_seg, beta=self.beta,
                    hprev=self.hprev, cur_page=self.cur_page)

    # ------------------------------------------------------------------ space management
    def _remaining(self):
        if self.cur_block is None:
            return -1
        return (self.m.NP - self.cur_page) * self.m.P - len(self.pend)

    def _sync(self, forced=False):
        if self.cur_block is None or not self.pend:
            if not forced:
                self.stats["syncs"] += 1
            if self.m.hook:
                self.m.hook("sync_done", None)
            return
        P = self.m.P
        data = bytes(self.pend)
        if len(data) % P:
            data += bytes([ERASED]) * (P - len(data) % P)
        for i in range(len(data) // P):
            self.m.program(self.cur_block, self.cur_page, data[i * P:(i + 1) * P])
            self.cur_page += 1
        self.pend = bytearray()
        self.guaranteed.update(self.g_pending); self.g_pending = []
        self.stats["forced_syncs" if forced else "syncs"] += 1
        if self.m.hook:
            self.m.hook("sync_done", None)

    def _reclaimable_tail(self):
        """Conservative rule: tail block b may be erased iff every record in b belongs to a segment
        <= W.  All records of b belong to segments <= last_seg stored in the summary of succ(b)."""
        if len(self.live) < 2:
            return False
        b, _, _ = self.live[0]
        if b == self.cur_block:
            return False
        if "reclaim_off_by_one" in self.mutant:
            # MUTANT: uses the summary of the tail itself (segments that ended BEFORE the tail opened)
            return self.live[0][2] <= self.W
        return self.live[1][2] <= self.W

    def reclaim(self):
        """Eager reclamation of tail blocks covered by the persisted watermark."""
        while self._reclaimable_tail():
            self._persist_before_erase()
            b, _, _ = self.live.popleft()
            self.m.erase(b); self.stats["erases"] += 1
            self.clean.add(b)

    def _persist_before_erase(self):
        """Lazy persistence: a verified acknowledgment is programmed into the
        acknowledgment area only when the first erase that relies on it is about to happen, so the number
        of ACK pages does not exceed the number of reclamation events."""
        if self.W > self.W_dur and self.ack_pending is not None and "erase_before_k" not in self.mutant:
            if "ack_in_log" not in self.mutant:
                self._ack_area_append(self.ack_pending)
            self.W_dur = self.W; self.ack_pending = None

    def _next_block(self):
        nb = 0 if self.cur_block is None else (self.cur_block + 1) % log_blocks(self.m)
        live_blocks = {b for b, _, _ in self.live}
        if nb in live_blocks:
            if nb != self.live[0][0]:
                raise RuntimeError("circular order broken")
            if self._reclaimable_tail():
                self._persist_before_erase()
                self.live.popleft()
            elif self.policy == "RING":
                ev_from = self.W + 1
                ev_to = self.live[1][2] if len(self.live) > 1 else self.last_seg
                for sgn in range(ev_from, ev_to + 1):
                    self.stats["evicted_segs"].add(sgn)
                self.live.popleft(); self.stats["evicted_blocks"] += 1
            else:
                return None                                  # SAFE: no space
        return nb

    def _open_block(self):
        """Close the current block (forced sync) and open the next one: erase-before-open, then B."""
        nb = self._next_block()
        if nb is None:
            return False
        self._sync(forced=True)
        if nb in self.clean and "double_erase" not in self.mutant:
            self.clean.discard(nb)                           # erased by reclamation in this session
        else:
            self.m.erase(nb); self.stats["erases"] += 1      # erase-before-open (also clears garbage)
        self.bseq += 1
        bs = enc_bs(self.bseq, self.W_dur, self.last_seg, self.beta, self.hprev)
        self.cur_block, self.cur_page, self.pend = nb, 0, bytearray(bs)
        self.live.append((nb, self.bseq, self.last_seg))
        return True

    def _room(self, n):
        """Ensure that n bytes fit in the current block; open a new block if needed."""
        if self._remaining() >= n:
            return True
        if n > self.m.E - BS_LEN:
            raise ValueError("record larger than an erase block")
        return self._open_block()

    def _can_open_more(self):
        """Is there a block that could be opened without data loss (SAFE) or at all (RING)?"""
        nb = 0 if self.cur_block is None else (self.cur_block + 1) % log_blocks(self.m)
        if nb not in {b for b, _, _ in self.live}:
            return True
        return self._reclaimable_tail() or self.policy == "RING"

    def reserve_pages(self):
        """Whole pages that must stay free in the head block after the current record and its Sync
        when no further block can be opened: one Sync for the closing record Z and one for an
        acknowledgment record K (each Sync pads to a page boundary).  Seeded defects:
        no_ack_reserve keeps room for Z only; byte_reserve uses a byte count z + P (padding ignored)."""
        P = self.m.P
        if "ack_in_log" not in self.mutant or "no_ack_reserve" in self.mutant:
            return -(-self.z_len // P)          # ACK lives in its own area: only Z must fit
        return -(-self.z_len // P) + -(-K_LEN // P)

    def _pages_after(self, nbytes):
        """Whole free pages left in the head block after appending nbytes and a Sync (-1: no room)."""
        r = self._remaining()
        return -1 if r < nbytes else (r - nbytes) // self.m.P

    def _admit(self, nbytes):
        """Can nbytes be appended to the head block while keeping the reserve?"""
        if "byte_reserve" in self.mutant:
            return self._remaining() >= nbytes + self.z_len + self.m.P
        return self._pages_after(nbytes) >= self.reserve_pages()

    def _can_open_more_without_ack(self):
        nb = 0 if self.cur_block is None else (self.cur_block + 1) % log_blocks(self.m)
        if nb not in {b for b, _, _ in self.live}:
            return True
        return self._reclaimable_tail() or self.policy == "RING"

    def _append(self, rec):
        self.pend += rec
        if self.cur_block is not None and self._remaining() < 0:
            raise RuntimeError("block overflow")

    # ------------------------------------------------------------------ segment operations (article 1)
    def open_segment(self, need):
        """Open a segment; `need` = bytes of the first frame. Space for H + F + Z must exist."""
        H_need = self.hdr_len
        def fits_here():
            ph = self._pages_after(H_need)               # the header is synced alone (I2)
            if ph < 0:
                return False
            if "byte_reserve" in self.mutant:
                return self._remaining() >= H_need + need + self.z_len + self.m.P
            return (ph * self.m.P - need) // self.m.P >= self.reserve_pages() and ph * self.m.P >= need
        if self._can_open_more():
            # another block is available: the reserve is not needed, only H + first frame must fit
            if "reserve_always" in self.mutant:
                need_new = not fits_here()
            else:
                need_new = self._remaining() < H_need or (self._pages_after(H_need) * self.m.P < need)
            if need_new and not self._open_block():
                return False
        elif not fits_here():
            return False
        if False:
            if not self._open_block():
                return False
        self.state = "OPENING"
        self.seg = self.last_seg + 1
        K, c = self.ks.encaps()
        self.opened_at = self.clock()
        H = a1.encode_header(self.kem_id, self.dev, self.seg, self.beta, self.opened_at, self.hprev, c)
        self.hH = h(H)
        self.ks.open_chain(K, self.hH); del K
        self._append(H); self.last_seg = self.seg
        self._sync()                                           # I2 (article 1)
        self.hprev = h(H)
        self.j = 0; self.tprev = b"\0" * 16; self.tags = []; self.unsynced = 0
        self.state = "OPEN"
        return True

    def seal_segment(self):
        t = self.clock()
        payload = struct.pack("<Q", self.j) + h(b"".join(self.tags))
        A = self.hH + b"seal" + self.tprev
        C, tag = self.ks.seal(self.j + 1, payload, A)
        rec = a1.encode_record(b"Z", self.j + 1, t, b"", C, tag)
        if self._remaining() < len(rec) and not self._room(len(rec)):
            # cannot happen when frame admission keeps the reserve; kept as a defensive abort
            self.ks.abort(); self.state = "NO_SEGMENT"; self.stats["abandoned_by_space"] = self.stats.get("abandoned_by_space", 0) + 1
            return
        self._append(rec); self._sync()
        self.hprev = h(rec); self.state = "NO_SEGMENT"

    def tick(self):
        if self.state == "OPEN" and self.delta_max is not None and self.clock() - self.opened_at >= self.delta_max:
            self.seal_segment()

    def append_frame(self, M, mu=b""):
        flen = a1.F_OVH + len(mu) + len(M)
        if self.state == "OPEN" and self.delta_max is not None and self.clock() - self.opened_at >= self.delta_max:
            self.seal_segment()
        if self.state != "OPEN":
            if not self.open_segment(flen):
                self.stats["dropped"] += 1; self.stats["dropped_bytes"] += len(M)
                return False
        # frame admission: the frame must fit together with the Z reserve, unless a new block can be
        # opened; frames never span blocks, Z of the segment may go to the next block.
        if not self._admit(flen):
            if self._can_open_more():
                if self._remaining() < flen:
                    if not self._open_block():
                        raise RuntimeError("unexpected")
            else:
                self.seal_segment(); self.stats["sealed_space"] += 1
                self.stats["dropped"] += 1; self.stats["dropped_bytes"] += len(M)
                return False
        self.j += 1
        t = self.clock()
        A = a1.assoc(self.hH, self.j, t, mu, self.tprev)
        C, tag = self.ks.encrypt(self.j, M, A)
        rec = a1.encode_record(b"F", self.j, t, mu, C, tag)
        self._append(rec)
        self.g_pending.append((self.seg, self.j))
        self.unsynced += 1
        if self.unsynced >= self.s:
            self._sync(); self.unsynced = 0
        self.tprev = tag; self.tags.append(tag); self.hprev = h(rec)
        if self.j >= self.n_max:
            self.seal_segment()
        return True

    def shutdown(self):
        if self.state == "OPEN":
            self.seal_segment()
        self._sync()

    # ------------------------------------------------------------------ export / acknowledgment
    def closed_upto(self):
        return self.last_seg - (1 if self.state == "OPEN" else 0)

    def export(self, limit_bytes=None):
        """Read closed segments with number > W from the medium (soft state only).
        Returns [(seg, [raw records])]; fills the tip cache used to check acknowledgments.
        Progress rule: if no further block can be opened, the open segment is
        sealed first (Z fits in the reserve), so that one contact can acknowledge every segment that
        holds the tail; otherwise an open segment starting in the tail would block reclamation."""
        if (self.state == "OPEN" and self.policy == "SAFE" and not self._can_open_more()
                and "no_seal_on_export" not in self.mutant):
            self.seal_segment()
        self._sync()
        segs, cur, sent = {}, None, 0
        for b, _, _ in list(self.live):
            buf = self.m.block_bytes(b)
            _, recs, _ = parse_block(buf, self.m.P)
            for off, kind, r in recs:
                if kind == "H":
                    cur = r["seg"] if self.W < r["seg"] <= self.closed_upto() else None
                    if cur is not None:
                        segs[cur] = [r["raw"]]
                elif kind in ("F", "Z") and cur in segs:
                    segs[cur].append(r["raw"])
        out = []
        for sg in sorted(segs):
            size = sum(len(x) for x in segs[sg])
            if limit_bytes is not None and sent + size > limit_bytes:
                break
            sent += size
            out.append((sg, segs[sg]))
            self.tip_cache[sg] = h(segs[sg][-1])
        return out

    def _ack_area_append(self, rec):
        """Append one ACK record (one page) to the acknowledgment area.  When the active block is full,
        the other block (holding only older ACKs) is erased and becomes active; the newest ACK is always
        in one of the two blocks, so a crash at any point keeps W_dur."""
        m = self.m
        if self.ack_page >= m.NP:
            area = ack_area_blocks(m)
            nxt = area[(area.index(self.ack_block) + 1) % len(area)]
            if "erase_active" in self.mutant:
                nxt = self.ack_block                 # MUTANT: erases the block holding the newest ACK
            m.erase(nxt); self.stats["erases"] += 1; self.stats["area_erases"] = self.stats.get("area_erases", 0) + 1
            self.ack_block, self.ack_page = nxt, 0
        page = rec + bytes([ERASED]) * (m.P - len(rec))
        m.program(self.ack_block, self.ack_page, page)
        self.ack_page += 1

    def ack_message(self, W2, tip):
        return b"ACK1" + self.dev + struct.pack("<Q", W2) + tip

    def receive_ack(self, W2, tip, sig):
        """Verify R's acknowledgment and persist the watermark BEFORE any erase relies on it."""
        msg = self.ack_message(W2, tip)
        ok = W2 > self.W and W2 <= self.closed_upto() or "no_ack_cap" in self.mutant and W2 > self.W
        ok = ok and (self.tip_cache.get(W2) == tip or "no_ack_cap" in self.mutant)
        if ok and not self.fake:
            ok = self.sig.verify(self.vk_R, msg, sig)
        if not ok:
            self.stats["rejected_acks"] += 1
            return False
        if "erase_before_k" in self.mutant:
            self.W = W2; self.ack_pending = None; self.reclaim()   # MUTANT: erase before K is durable
        rec = enc_k(W2, h(msg))
        if "ack_in_log" not in self.mutant:
            self.W, self.ack_pending = W2, rec       # verified; programmed before the first erase relying on it
            self.stats["acks"] += 1
            if self.eager:
                self.reclaim()
            return True
        # ---- design variant of version 2 (ACK in the log head), kept as a seeded defect "ack_in_log"
        if (not self._can_open_more_without_ack()) and "no_ack_reserve" not in self.mutant:
            # the head block is the last writable space: spend the reserve only on an ack that
            # unlocks reclamation of the tail, otherwise defer (R re-acknowledges at the next export)
            if not (len(self.live) >= 2 and self.live[1][2] <= W2):
                self.stats["deferred_acks"] = self.stats.get("deferred_acks", 0) + 1
                return False
        if not self._room(len(rec)):
            # SAFE policy with a completely full medium: K must be durable before any erase.  The head
            # block always keeps room for Z; K uses the same reserve after sealing the open segment.
            if self.state == "OPEN":
                self.seal_segment()
            if self._remaining() < len(rec):
                self.stats["rejected_acks"] += 1
                return False
        self._append(rec); self._sync()
        self.W = self.W_dur = W2; self.stats["acks"] += 1
        if self.eager:
            self.reclaim()
        return True


# ============================================================================ trusted party R
class TrustedR:
    """Recovery side: decrypts exported segments, keeps its own archive and acknowledges the longest
    contiguous verified prefix.  With fake=True it only counts bytes (capacity simulation)."""

    def __init__(self, dk, sk_sig, sig_alg, dev=b"D" * 16, fake=False):
        self.dk, self.sk, self.sig, self.dev, self.fake = dk, sk_sig, sig_alg, dev, fake
        self.W = 0
        self.tip = None
        self.archive = {}            # (seg, j) -> plaintext
        self.anomalies = []
        self.received_bytes = 0

    def _recover_segment(self, raws):
        """Decrypt one exported segment (list of raw records). Returns (frames dict, ok)."""
        hd = a1.parse_header(raws[0], 0)
        if hd is None:
            return {}, False
        kem = a1.KEMS[hd["kem_id"]][1]
        K = kem.decaps(self.dk, hd["c"])
        hH = h(hd["raw"])
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        ck = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"init" + hH).derive(K)
        tprev = b"\0" * 16; frames = {}; tags = []
        for raw in raws[1:]:
            r = a1.parse_record(raw, 0)
            if r is None:
                return frames, False
            label = b"step" if r["typ"] == b"F" else b"seal"
            o = HKDFExpand(algorithm=hashes.SHA256(), length=76, info=label + struct.pack("<I", r["j"])).derive(ck)
            k, nonce, ck2 = o[:32], o[32:44], o[44:]
            A = a1.assoc(hH, r["j"], r["t"], r["mu"], tprev) if r["typ"] == b"F" else hH + b"seal" + tprev
            try:
                M = AESGCM(k).decrypt(nonce, r["C"] + r["tag"], A)
            except Exception:
                return frames, False
            if r["typ"] == b"F":
                frames[(hd["seg"], r["j"])] = M; tprev = r["tag"]; ck = ck2; tags.append(r["tag"])
            else:
                n, hs = struct.unpack("<Q", M[:8])[0], M[8:]
                if n != len(tags) or hs != h(b"".join(tags)):
                    return frames, False
        return frames, True

    def receive(self, exported):
        """Returns (W2, tip, sig) or None."""
        W2, tip = None, None
        expect = self.W + 1
        for sg, raws in exported:
            self.received_bytes += sum(len(x) for x in raws)
            if sg < expect:
                continue
            if sg > expect:
                self.anomalies.append(("gap", expect, sg))      # evicted or deleted: not distinguishable
            if self.fake:
                ok = True
                hd = a1.parse_header(raws[0], 0)
                for raw in raws[1:]:
                    rr = a1.parse_record(raw, 0)
                    if rr and rr["typ"] == b"F":
                        self.archive[(hd["seg"], rr["j"])] = None
            else:
                frames, ok = self._recover_segment(raws)
                self.archive.update(frames)
            if not ok:
                self.anomalies.append(("bad", sg))
                break
            W2, tip, expect = sg, h(raws[-1]), sg + 1
        if W2 is not None:
            self.W, self.tip = W2, tip
        else:
            # re-acknowledgment: the device may have lost an accepted but not yet
            # persisted ACK at reboot; R acknowledges the largest segment of THIS export that its archive covers
            old = [(sg, h(raws[-1])) for sg, raws in exported if sg <= self.W]
            if not old:
                return None
            W2, tip = max(old)
        msg = b"ACK1" + self.dev + struct.pack("<Q", W2) + tip
        sig = b"" if self.fake else self.sig.sign(self.sk, msg)
        return W2, tip, sig


# ============================================================================ full-scan oracle boot
def fullscan_view(m):
    """Reference boot: reads every page of every block and computes the boot-relevant state from the
    records themselves.  The log is the block chain (log_chain); W, last_seg and beta are maxima over
    all summaries and records of the chain; tail blocks covered by W are dropped; for the remaining
    blocks every summary is checked against the records that precede it.  Returns (view, inconsistencies).
    Used as a differential-testing oracle for LDevice.boot()."""
    summ, content = {}, {}
    BL = log_blocks(m)
    for b in range(BL):
        bs, recs, end = parse_block(m.block_bytes(b), m.P)
        if bs is not None:
            summ[b], content[b] = bs, recs
    chain = log_chain(summ, BL)
    W = last_seg = beta = 0
    W = read_ack_area_full(m); W_area0 = W
    for b, _, _ in chain:
        W = max(W, summ[b]["W"]); last_seg = max(last_seg, summ[b]["last_seg"]); beta = max(beta, summ[b]["beta"])
        for off, kind, r in content[b]:
            if kind == "H": last_seg = max(last_seg, r["seg"]); beta = max(beta, r["boot"])
    W_all = W_area0                      # BS.W must not exceed the bound stored in the area
    while len(chain) >= 2 and chain[1][2] <= W:
        chain.pop(0)
    bad = []
    hprev = None; Wc = lsc = None
    for idx, (b, q, _) in enumerate(chain):
        bs = summ[b]
        if idx == 0:
            Wc, lsc, hprev = bs["W"], bs["last_seg"], bs["h_last"]
            if Wc > W_all: bad.append(("bs.W>W_area", b, Wc, W_all))
        else:
            if bs["W"] < Wc or bs["W"] > W_all: bad.append(("bs.W", b, bs["W"], Wc))   # BS.W non-decreasing, <= W_area
            Wc = bs["W"]
            if bs["last_seg"] != lsc: bad.append(("bs.last_seg", b, bs["last_seg"], lsc))
            if bs["h_last"] != hprev: bad.append(("bs.h_last", b))
        for off, kind, r in content[b]:
            if kind == "K":
                if r["W"] <= Wc: bad.append(("K-not-monotone", b, r["W"], Wc))
                Wc = max(Wc, r["W"])
            elif kind == "H":
                if r["seg"] != lsc + 1: bad.append(("seg-gap", b, r["seg"], lsc))
                lsc = r["seg"]
            if kind in ("H", "F", "Z"):
                hprev = h(r["raw"])
    cur_page = 0
    if chain:
        hb = chain[-1][0]
        cur_page = max([p for p in range(m.NP) if not _page_erased(m.read(hb, p))], default=-1) + 1
    view = dict(head=chain[-1][0] if chain else None, tail=chain[0][0] if chain else None,
                order=[b for b, _, _ in chain], W=W, last_seg=last_seg, beta=beta + 1,
                hprev=hprev if chain else b"\0" * 32, cur_page=cur_page)
    return view, bad


def all_segments_on_medium(m):
    """{seg: (status, n_frames)} for every segment whose header is on the medium (log order)."""
    blocks = []
    for b in range(log_blocks(m)):
        bs, recs, _ = parse_block(m.block_bytes(b), m.P)
        if bs is not None:
            blocks.append((bs["bseq"], recs))
    blocks.sort()
    segs, cur = {}, None
    for _, recs in blocks:
        for off, kind, r in recs:
            if kind == "H":
                cur = r["seg"]; segs[cur] = ["ABANDONED", 0]
            elif kind == "F" and cur in segs:
                segs[cur][1] += 1
            elif kind == "Z" and cur in segs:
                segs[cur][0] = "SEALED"
    return segs
