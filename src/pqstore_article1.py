"""Reference prototype of the segmented storage format (article v2/FINAL, section "Модель носія").

Not production code: Python cannot guarantee zeroization of secrets in RAM, so RAM-related
requirements (P2 of the article) are NOT validated by this prototype.  What it does model
exactly is the on-medium format, the order of persistent operations, recovery after power loss,
and the key-state lifecycle at the level of the key-schedule module's own bookkeeping.

Crypto: ML-KEM (kyber-py, FIPS 203), HKDF-SHA256 and AES-256-GCM (pyca/cryptography).
"""
import hashlib, struct, zlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives import hashes
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

KEMS = {1: ("ML-KEM-512", ML_KEM_512, 768), 2: ("ML-KEM-768", ML_KEM_768, 1088), 3: ("ML-KEM-1024", ML_KEM_1024, 1568)}
MAGIC = b"PQSH"
H0 = 81          # header bytes without the KEM ciphertext
F_OVH = 39       # frame overhead: type1 len4 j4 t8 mlen2 tag16 crc4
Z_PAYLOAD = 40   # seal payload: n (8) + H(tag_1..tag_n) (32)
Z_LEN = Z_PAYLOAD + F_OVH  # 79
ERASED = 0xFF

def h(b):
    return hashlib.sha256(b).digest()

def crc(b):
    return struct.pack("<I", zlib.crc32(b) & 0xFFFFFFFF)

# ----------------------------------------------------------------------------- medium
class Medium:
    """Simulated flash medium with a write-back buffer.

    mode "byte": byte-programmable medium or file system: pending bytes are appended to a volatile
                 buffer; Sync makes everything durable; no padding.
    mode "page": raw page-program-once NAND-like medium with page size P: data is collected in a
                 page buffer; Sync programs the current partial page padded with 0xFF and the next
                 record starts on the next page.
    Every persistent operation is recorded in `trace` so that crash images can be built.
    """
    def __init__(self, mode="byte", page=2048, capacity=1 << 22):
        self.mode, self.P = mode, page
        self.durable = bytearray([ERASED]) * capacity
        self.dlen = 0                 # end of durable area
        self.pending = bytearray()    # appended, not yet durable
        self.trace = []               # ("append", bytes) / ("sync",)
        self.syncs = 0

    def tail(self):
        return self.dlen + len(self.pending)

    def append(self, b, meta=None):
        self.trace.append(("append", bytes(b), meta))
        self.pending += b

    def align_next(self):
        """Start the next segment on a fresh unit (used after recovery; page mode only)."""
        if self.mode == "page":
            pos = self.tail()
            if pos % self.P:
                pad = self.P - pos % self.P
                self.trace.append(("pad", pad))
                self.pending += bytes([ERASED]) * pad

    def sync(self):
        self.trace.append(("sync",))
        self.syncs += 1
        if self.mode == "page" and len(self.pending) % self.P and (self.dlen + len(self.pending)) % self.P:
            pad = self.P - (self.dlen + len(self.pending)) % self.P
            self.pending += bytes([ERASED]) * pad
        self.durable[self.dlen:self.dlen + len(self.pending)] = self.pending
        self.dlen += len(self.pending)
        self.pending = bytearray()

    def image(self):
        """Durable content of the medium (what survives a power loss right now, without torn bytes)."""
        return bytes(self.durable[:self.dlen])

    @classmethod
    def from_image(cls, img, mode="byte", page=2048, capacity=1 << 22):
        m = cls(mode, page, capacity)
        m.durable[:len(img)] = img
        m.dlen = len(img)
        return m

# ----------------------------------------------------------------------------- key schedule module
class KeySchedule:
    """Single owner of key state.  Exposes no operation that returns key bytes (rule З1).

    For validation only, every secret it creates is reported to an external oracle (test build),
    and the set of live chain keys is tracked to check invariant I3 at observation points.
    """
    def __init__(self, ek, kem_id=2, oracle=None, entropy=os.urandom):
        self.kem_name, self.kem, self.ct_len = KEMS[kem_id]
        self.ek = ek
        self.oracle = oracle if oracle is not None else []
        self.live_ck = {}        # name -> bytes; live chain keys
        self.max_live_ck = 0     # max observed inside operations (transient)
        self.ck = None
        self.entropy = entropy

    def _reg(self, kind, v):
        self.oracle.append((kind, v))

    def _ck_set(self, name, v):
        self.live_ck[name] = v
        self.max_live_ck = max(self.max_live_ck, len(self.live_ck))

    def _ck_del(self, name):
        self.live_ck.pop(name, None)

    def check_ek(self):
        # FIPS 203 §7.2 input checking is performed inside kyber-py encaps (type/modulus checks);
        # here we additionally check the length.
        if len(self.ek) not in (800, 1184, 1568):
            raise ValueError("bad encapsulation key length")

    def encaps(self):
        self.check_ek()
        K, c = self.kem.encaps(self.ek)
        self._reg("K", K)
        return K, c

    def open_chain(self, K, hH):
        ck0 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"init" + hH).derive(K)
        self._reg("ck", ck0)
        self.ck = ck0
        self._ck_set("cur", ck0)
        return None   # K is dropped by the caller immediately (Zeroize(K))

    def _step(self, label, j):
        out = HKDFExpand(algorithm=hashes.SHA256(), length=76, info=label + struct.pack("<I", j)).derive(self.ck)
        k, nonce, ck2 = out[:32], out[32:44], out[44:]
        self._reg("k", k); self._reg("ck", ck2)
        return k, nonce, ck2

    def encrypt(self, j, M, A):
        k, nonce, ck2 = self._step(b"step", j)
        self._ck_set("new", ck2)              # transient: two chain keys alive
        old = self.ck
        self.ck = ck2
        self._ck_del("cur"); self.live_ck["cur"] = self.live_ck.pop("new")   # Zeroize(ck_{j-1})
        ct = AESGCM(k).encrypt(nonce, M, A)
        return ct[:-16], ct[-16:]

    def seal(self, j, payload, A):
        k, nonce, ck2 = self._step(b"seal", j)
        self._ck_set("new", ck2)
        ct = AESGCM(k).encrypt(nonce, payload, A)
        self.abort()
        return ct[:-16], ct[-16:]

    def abort(self):
        self.ck = None
        self.live_ck.clear()

    def live_chain_keys(self):
        return len(self.live_ck)

# ----------------------------------------------------------------------------- codec
def encode_header(kem_id, dev, seg, boot, t, hprev, c):
    body = MAGIC + bytes([1, 0, kem_id, 1, 1]) + dev + struct.pack("<QIQ", seg, boot, t) + hprev + c
    return body + crc(body)

def parse_header(buf, off):
    if buf[off:off + 4] != MAGIC or off + 9 > len(buf):
        return None
    kem_id = buf[off + 6]
    if kem_id not in KEMS:
        return None
    ln = H0 + KEMS[kem_id][2]
    rec = buf[off:off + ln]
    if len(rec) < ln or crc(rec[:-4]) != rec[-4:]:
        return None
    dev = rec[9:25]
    seg, boot, t = struct.unpack("<QIQ", rec[25:45])
    hprev = rec[45:77]
    c = rec[77:77 + KEMS[kem_id][2]]
    return dict(kem_id=kem_id, dev=dev, seg=seg, boot=boot, t=t, hprev=hprev, c=c, raw=bytes(rec), len=ln)

def encode_record(typ, j, t, mu, C, tag):
    body = typ + struct.pack("<IIQH", len(C), j, t, len(mu)) + mu + C + tag
    return body + crc(body)

def parse_record(buf, off):
    if off + 19 > len(buf) or buf[off:off + 1] not in (b"F", b"Z"):
        return None
    clen, j, t, mlen = struct.unpack("<IIQH", buf[off + 1:off + 19])
    ln = 19 + mlen + clen + 16 + 4
    rec = buf[off:off + ln]
    if len(rec) < ln or crc(rec[:-4]) != rec[-4:]:
        return None
    mu = rec[19:19 + mlen]; C = rec[19 + mlen:19 + mlen + clen]; tag = rec[19 + mlen + clen:19 + mlen + clen + 16]
    return dict(typ=rec[:1], j=j, t=t, mu=mu, C=C, tag=tag, raw=bytes(rec), len=ln)

def assoc(hH, j, t, mu, tprev):
    return hH + struct.pack("<IQ", j, t) + mu + tprev

# ----------------------------------------------------------------------------- scanning (shared by device and R)
def scan(buf, unit=1):
    """Return list of segments found on the medium: header + longest valid record prefix.
    Segments start at offsets that are multiples of `unit`; garbage after a torn tail is skipped."""
    segs = []; off = 0; n = len(buf)
    while off < n:
        hd = parse_header(buf, off)
        if hd is None:
            off += unit if unit > 1 else 1
            if unit > 1 and off % unit:
                off += unit - off % unit
            continue
        if segs and hd["seg"] <= segs[-1]["hdr"]["seg"]:
            off += unit; continue
        recs = []; p = off + hd["len"]; sealed = False
        while True:
            if unit > 1 and p < n and buf[p] == ERASED and p % unit:
                nb = p + (unit - p % unit)          # page padding written by Sync on a page medium
                if all(x == ERASED for x in buf[p:min(nb, n)]):
                    p = nb
            r = parse_record(buf, p)
            if r is None:
                break
            recs.append((p, r)); p += r["len"]
            if r["typ"] == b"Z":
                sealed = True; break
        segs.append(dict(hdr=hd, start=off, recs=recs, end=p, sealed=sealed))
        off = p if p > off else off + 1
        if unit > 1 and off % unit:
            off += unit - off % unit
    return segs

def q_state(seg):
    return "SEALED" if seg["sealed"] else "ABANDONED"

# ----------------------------------------------------------------------------- device side
class Device:
    def __init__(self, medium, ek, kem_id=2, dev=b"D" * 16, n_max=8, s=1, oracle=None, clock=None, delta_max=None):
        self.m, self.ek, self.kem_id, self.dev = medium, ek, kem_id, dev
        self.n_max, self.s, self.delta_max = n_max, s, delta_max
        self.oracle = oracle if oracle is not None else []
        self.ks = KeySchedule(ek, kem_id, self.oracle)
        self.clock = clock or (lambda: 0)
        self.state = "NONE"; self.seg = 0; self.boot = 0; self.hprev = b"\0" * 32
        self.recover_on_boot()

    # Alg. 4
    def recover_on_boot(self):
        buf = self.m.image()
        segs = scan(buf, self.m.P if self.m.mode == "page" else 1)
        if segs:
            last = segs[-1]
            self.seg = last["hdr"]["seg"]; self.boot = last["hdr"]["boot"] + 1
            lastrec = last["recs"][-1][1]["raw"] if last["recs"] else last["hdr"]["raw"]
            self.hprev = h(lastrec)
            self.recovered_state = q_state(last)
            # first free position: after the last valid structure and after any torn (non-erased) bytes
            end = len(buf)
            while end > 0 and buf[end - 1] == ERASED:
                end -= 1
            end = max(end, last["end"])
            self.m.dlen = end if self.m.mode == "byte" else ((end + self.m.P - 1) // self.m.P) * self.m.P
        else:
            self.recovered_state = None
        self.state = "NONE"

    # Alg. 1
    def open_segment(self):
        self.state = "OPENING"
        self.seg += 1
        try:
            K, c = self.ks.encaps()
            self.opened_at = self.clock()
            H = encode_header(self.kem_id, self.dev, self.seg, self.boot, self.opened_at, self.hprev, c)
            self.hH = h(H)
            self.ks.open_chain(K, self.hH); del K
            self.m.append(H, ("H", self.seg, self.opened_at)); self.m.sync()      # invariant I2
        except Exception:
            self.ks.abort(); self.state = "NONE"; raise
        self.j = 0; self.tprev = b"\0" * 16; self.tags = []; self.unsynced = 0
        self.last_raw = H
        self.state = "OPEN"

    # Alg. 2
    def expired(self, now=None):
        if self.delta_max is None or self.state != "OPEN":
            return False
        now = self.clock() if now is None else now
        return now - self.opened_at >= self.delta_max

    def tick(self):
        """Timer event: close the segment when Delta_max has elapsed, even without new data."""
        if self.expired():
            self.seal_segment()

    def append_frame(self, M, mu=b""):
        if self.state == "OPEN" and self.expired():       # v3: check Delta_max BEFORE encrypting the frame
            self.seal_segment()
        if self.state != "OPEN":
            self.open_segment()                                   # rotation / lazy open (storage-level automaton)
        try:
            self.j += 1
            t = self.clock()
            A = assoc(self.hH, self.j, t, mu, self.tprev)
            C, tag = self.ks.encrypt(self.j, M, A)
            rec = encode_record(b"F", self.j, t, mu, C, tag)
            self.m.append(rec, ("F", self.seg, self.j, bytes(M), t))
            self.unsynced += 1
            if self.unsynced >= self.s:
                self.m.sync(); self.unsynced = 0
            self.tprev = tag
            self.tags.append(tag); self.last_raw = rec
        except Exception:
            self.ks.abort(); self.state = "NONE"; raise
        if self.j >= self.n_max:
            self.seal_segment()

    # Alg. 3
    def seal_segment(self):
        t = self.clock()
        payload = struct.pack("<Q", self.j) + h(b"".join(self.tags))
        A = self.hH + b"seal" + self.tprev
        C, tag = self.ks.seal(self.j + 1, payload, A)
        rec = encode_record(b"Z", self.j + 1, t, b"", C, tag)
        self.m.append(rec, ("Z", self.seg)); self.m.sync()
        self.hprev = h(rec); self.state = "SEALED"

# ----------------------------------------------------------------------------- trusted party R
def recover_R(buf, dk, unit=1):
    """Return {(seg, j): plaintext} and a report."""
    out = {}; report = []
    for sg in scan(buf, unit):
        hd = sg["hdr"]
        kem = KEMS[hd["kem_id"]][1]
        K = kem.decaps(dk, hd["c"])
        hH = h(hd["raw"])
        ck = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"init" + hH).derive(K)
        tprev = b"\0" * 16; ok = 0; status = "SEALED" if sg["sealed"] else "ABANDONED"; tags = []
        for _, r in sg["recs"]:
            label = b"step" if r["typ"] == b"F" else b"seal"
            outk = HKDFExpand(algorithm=hashes.SHA256(), length=76, info=label + struct.pack("<I", r["j"])).derive(ck)
            k, nonce, ck2 = outk[:32], outk[32:44], outk[44:]
            A = assoc(hH, r["j"], r["t"], r["mu"], tprev) if r["typ"] == b"F" else hH + b"seal" + tprev
            try:
                M = AESGCM(k).decrypt(nonce, r["C"] + r["tag"], A)
            except Exception:
                status = "TAG_FAIL"; break
            if r["typ"] == b"F":
                out[(hd["seg"], r["j"])] = M; tprev = r["tag"]; ck = ck2; ok += 1; tags.append(r["tag"])
            else:
                n, hs = struct.unpack("<Q", M[:8])[0], M[8:]
                if n != ok or hs != h(b"".join(tags)):
                    status = "SEAL_MISMATCH"
        report.append((hd["seg"], hd["boot"], status, ok))
    return out, report

def audit_R(buf, dk, unit=1):
    """Recovery plus the archive-level checks that the article assigns to module R (recover_R alone does not
    check them): consecutive segment numbers, the h_prev chain
    between segments, and per-segment tag / seal failures.  Returns (plaintexts, report, anomalies)."""
    out, report = recover_R(buf, dk, unit)
    segs = scan(buf, unit)
    anomalies = []
    for (seg, boot, status, ok) in report:
        if status in ("TAG_FAIL", "SEAL_MISMATCH"):
            anomalies.append(("segment", seg, status))
    for a, b in zip(segs, segs[1:]):
        if b["hdr"]["seg"] != a["hdr"]["seg"] + 1:
            anomalies.append(("gap", a["hdr"]["seg"], b["hdr"]["seg"]))
        last = a["recs"][-1][1]["raw"] if a["recs"] else a["hdr"]["raw"]
        if b["hdr"]["hprev"] != h(last):
            anomalies.append(("hprev", b["hdr"]["seg"]))
    if segs and segs[0]["hdr"]["seg"] != 1:
        anomalies.append(("missing-first", segs[0]["hdr"]["seg"]))
    return out, report, anomalies
