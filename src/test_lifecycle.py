"""Tests for article 2 (lifecycle extension). Run: python test_lifecycle.py [--quick]

L1  crash injection + differential boot + durability, SAFE policy (several configurations)
L2  crash injection, RING policy: every lost guaranteed frame belongs to an evicted segment
L3  boot cost: bounded boot reads (bound (4) of the article), full scan reads B*NP; equal results
L4  acknowledgment checks: forged / replayed / wrong-tip / not-closed acks are rejected, nothing erased
L5  liveness: after a full contact all closed segments are acknowledged and all blocks but the head reclaimed
L6  article-1 properties preserved: no key value on the medium, <= 1 chain key at observation points
L7  seeded defects (mutants): each must be detected by L1/L4/L5-type checks
L8  SAFE deadlock check: without the acknowledgment reserve a full medium can never be reclaimed
L9  wear: erases per block opening (known-clean soft state vs double erase)
L10 randomised workloads, every crash point and variant (SAFE and RING)
L11 double faults (SAFE): crash -> boot -> second session (frames, contact, reclaim) -> second crash at
    every point of the second session -> boot -> recovery; guaranteed frames of both sessions
"""
import sys, os, json, random, copy, hashlib, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lifecycle as L
import pqstore_article1 as a1
from dilithium_py.ml_dsa import ML_DSA_44
from kyber_py.ml_kem import ML_KEM_768

QUICK = "--quick" in sys.argv
random.seed(20261218)
EK, DK = ML_KEM_768.keygen()
VK, SK = ML_DSA_44.keygen()
RESULTS = {}
TORN = "half"     # torn-page model: "half" = first P/2 bytes survive, rest garbage; "full" = whole page garbage

# ------------------------------------------------------------------ R with caching (speed only)
_dec_cache = {}
class CachedR(L.TrustedR):
    def _recover_segment(self, raws):
        key = hashlib.sha256(b"".join(raws)).digest()
        if key not in _dec_cache:
            _dec_cache[key] = super()._recover_segment(raws)
        return _dec_cache[key]

def clone_R(R):
    c = CachedR(DK, SK, ML_DSA_44)
    c.W, c.tip, c.archive = R.W, R.tip, dict.fromkeys(R.archive)
    return c

# ------------------------------------------------------------------ workload with snapshot hook
class Recorder:
    """Records (kind, info, snapshot_after, guaranteed, R-state) at every primitive medium operation."""
    def __init__(self, m):
        self.m, self.points, self.dev, self.R, self.G = m, [], None, None, set()
        self.erase_checks = []
        m.hook = self.hook
    def hook(self, kind, info):
        if kind == "sync_done":
            return
        if kind == "erase_begin":
            self.check_erase(info)
        G = set(self.G) | (set(self.dev.guaranteed) if self.dev else set())
        self.points.append((kind, info, self.m.snapshot(), G, (self.R.W, self.R.tip, frozenset(self.R.archive))))
    def check_erase(self, b):
        """I4: a block holding a record of segment i may be erased only if a durable K covers i
        (RING eviction is reported separately)."""
        m = self.m
        bs, recs, _ = L.parse_block(m.block_bytes(b), m.P)
        if bs is None:
            return
        segs = set()
        cur = bs["last_seg"]
        for off, kind, r in recs:
            if kind == "H":
                cur = r["seg"]
            if kind in ("H", "F", "Z") and cur:
                segs.add(cur)
        Wdur = L.fullscan_view(m)[0]["W"]
        if segs and max(segs) > Wdur:
            self.erase_checks.append((b, max(segs), Wdur))

def run_workload(cfg, mutant=None, policy="SAFE", rec=True):
    """Deterministic workload: frames, contacts (export + ack), a clean reboot, a full medium."""
    m = L.NandMedium(cfg["B"] + L.ACK_BLOCKS, cfg["NP"], cfg["P"])
    fk = cfg.get("fake", False)
    R = L.TrustedR(DK, SK, ML_DSA_44, fake=True) if fk else CachedR(DK, SK, ML_DSA_44)
    r = Recorder(m) if rec else None
    clock = [0.0]
    mk = lambda: L.LDevice(m, EK, VK, ML_DSA_44, policy=policy, n_max=cfg["n"], s=cfg["s"],
                           delta_max=cfg.get("delta"), clock=lambda: int(clock[0]), mutant=mutant, fake=fk)
    if r: r.R = R
    d = mk()
    if r: r.dev = d
    ev = set()
    for step, op in enumerate(cfg["ops"]):
        if op[0] == "F":
            for i in range(op[1]):
                clock[0] += cfg.get("dt", 1.0)
                d.tick()
                d.append_frame(bytes([(step * 7 + i) % 251]) * cfg["L"])
        elif op[0] == "C":                          # contact
            ex = d.export(limit_bytes=op[1] if len(op) > 1 else None)
            a = R.receive(ex)
            if a:
                d.receive_ack(*a)
        elif op[0] == "S":
            d.shutdown()
        elif op[0] == "B":                          # clean reboot
            ev |= d.stats["evicted_segs"]
            if r: r.G |= d.guaranteed
            G = d.guaranteed
            d = mk()
            if r: r.dev = d
    if r: r.G |= d.guaranteed
    d.stats["evicted_segs"] = ev | d.stats["evicted_segs"]     # union over all sessions
    return m, d, R, r

def crash_variants(points, m0, start=None):
    """Yield (label, image) for every crash point: between operations and torn operations.
    `start` = medium image before the first recorded operation (default: empty medium)."""
    B, NP, P = m0.B, m0.NP, m0.P
    prev = [list(x) for x in start] if start is not None else [[None] * NP for _ in range(B)]
    prevG, prevR = set(), (0, None, frozenset())
    for idx, (kind, info, snap, G, Rst) in enumerate(points):
        if kind == "program":
            b, p, data = info
            torn = [list(x) for x in prev]
            torn[b][p] = (data[:P // 2] + bytes([0x5A]) * (P - P // 2)) if TORN == "half" else bytes([0x5A]) * P
            yield ("torn-program", torn, G, Rst)     # G/R at the start of this op (see note)
            yield ("after-program", snap, G, Rst)
        elif kind == "erase_begin":
            b = info
            yield ("before-erase", snap, G, Rst)
            t1 = [list(x) for x in snap]; t1[b] = [None] + t1[b][1:]                   # first page erased
            yield ("torn-erase-first", t1, G, Rst)
            t2 = [list(x) for x in snap]; t2[b] = [t2[b][0]] + [None] * (NP - 1)       # summary survives
            yield ("torn-erase-rest", t2, G, Rst)
            t3 = [list(x) for x in snap]; t3[b] = [bytes([0xA5]) * P] + t3[b][1:]      # garbage first page
            yield ("torn-erase-garbage", t3, G, Rst)
        elif kind == "erase_end":
            yield ("after-erase", snap, G, Rst)
        prev, prevG, prevR = snap, G, Rst

def check_image(cfg, img, G, Rst, policy="SAFE", mutant=None, evicted=None, label=""):
    """Boot on a crash image and check: bounded boot == full-scan oracle, summaries consistent,
    durability of guaranteed frames (SAFE) / losses only in evicted segments (RING)."""
    m = L.NandMedium.from_snapshot(img, cfg["B"], cfg["NP"], cfg["P"], cfg.get("k", 2))
    ref, bad = L.fullscan_view(m)
    try:
        d = L.LDevice(m, EK, VK, ML_DSA_44, policy=policy, n_max=cfg["n"], s=cfg["s"], mutant=mutant,
                      fake=cfg.get("fake", False))
    except Exception as e:
        return dict(boot_error=repr(e))
    v = d.boot_view
    out = {}
    if v != ref:
        out["boot_mismatch"] = {k: (v[k], ref[k]) for k in v if v[k] != ref[k] and k != "hprev"} or {"hprev": 1}
    if bad:
        if policy == "RING" and label.startswith("torn-erase"):
            out["damaged_evicted_tail"] = bad[:3]      # torn eviction of the tail: expected under RING
        else:
            out["inconsistent"] = bad[:3]
    if cfg.get("fake"):
        R2 = L.TrustedR(DK, SK, ML_DSA_44, fake=True); R2.W, R2.tip, R2.archive = Rst[0], Rst[1], dict.fromkeys(Rst[2])
    else:
        R2 = clone_R(type("X", (), dict(W=Rst[0], tip=Rst[1], archive=dict.fromkeys(Rst[2])))())
    ex = d.export()
    R2.receive(ex)
    have = set(R2.archive)
    lost = {g for g in G if g not in have}
    if lost:
        if policy == "RING" and evicted is not None and all(g[0] in evicted for g in lost):
            pass
        else:
            out["lost"] = sorted(lost)[:5]
    return out

CONFIGS = [
    # B blocks, NP pages/block, P page size, n frames/segment, s sync interval, L frame payload
    dict(name="c1", B=4, NP=8, P=512, n=2, s=1, L=64,
         ops=[("F", 10), ("C",), ("F", 14), ("B",), ("F", 6), ("C",), ("F", 12), ("S",), ("C",), ("F", 8)]),
    dict(name="c2", B=5, NP=6, P=512, n=3, s=2, L=100,
         ops=[("F", 12), ("C",), ("F", 20), ("C", 3000), ("F", 9), ("B",), ("C",), ("F", 15)]),
    dict(name="c3-span", B=4, NP=8, P=256, n=40, s=3, L=40,        # segments longer than a block
         ops=[("F", 50), ("S",), ("C",), ("F", 45), ("C",), ("F", 30)]),
    dict(name="c4-delta", B=5, NP=8, P=512, n=50, s=1, L=64, delta=4.0, dt=1.0,
         ops=[("F", 12), ("C",), ("F", 25), ("B",), ("F", 8), ("C",), ("F", 20)]),
]
if QUICK:
    CONFIGS = CONFIGS[:2]

def L1_L2(policy):
    tot = dict(points=0, images=0, mismatch=0, inconsistent=0, lost=0, boot_error=0, erase_violations=0,
               damaged_evicted_tail=0, by_label={})
    examples = []
    for cfg in CONFIGS:
        m, d, R, r = run_workload(cfg, policy=policy)
        tot["points"] += len(r.points)
        tot["erase_violations"] += 0 if policy == "RING" else len(r.erase_checks)
        evicted = d.stats["evicted_segs"]
        for label, img, G, Rst in crash_variants(r.points, m):
            res = check_image(cfg, img, G, Rst, policy=policy, evicted=evicted, label=label)
            tot["images"] += 1
            tot["by_label"][label] = tot["by_label"].get(label, 0) + 1
            for k in ("boot_mismatch", "inconsistent", "lost", "boot_error", "damaged_evicted_tail"):
                if k in res:
                    tot[{"boot_mismatch": "mismatch"}.get(k, k)] += 1
                    if len(examples) < 5:
                        examples.append((cfg["name"], label, res))
        tot.setdefault("per_config", {})[cfg["name"]] = dict(points=len(r.points), stored_frames=len(d.guaranteed),
                                                             stats={k: (len(v) if isinstance(v, set) else v) for k, v in d.stats.items()})
    tot["examples"] = examples
    return tot

def L3():
    rows = []
    for (B, NP, P) in [(8, 16, 512), (32, 64, 2048), (128, 64, 2048)] if QUICK else [(8, 16, 512), (32, 64, 2048), (128, 64, 2048), (256, 64, 2048)]:
        cfg = dict(B=B, NP=NP, P=P, n=20, s=4, L=480)
        m = L.NandMedium(B + L.ACK_BLOCKS, NP, P)
        d = L.LDevice(m, EK, VK, ML_DSA_44, n_max=20, s=4)
        R = L.TrustedR(DK, SK, ML_DSA_44)
        L.LDevice.export  # noqa
        i = 0
        target = int(B * NP * 0.8)
        # fill ~80 % of pages using fake-crypto writes for speed (record lengths identical)
        dfast = L.LDevice(m, EK, VK, ML_DSA_44, n_max=20, s=4, fake=True)
        while sum(1 for b in range(B) for p in range(NP) if m.pages[b][p] is not None) < target:
            if not dfast.append_frame(b"x" * 480):
                break
        closed = dfast.closed_upto()
        for i in range(NP + NP // 2 + 1):                  # ~1.5 area blocks of ACK pages: one block switch
            dfast._ack_area_append(L.enc_k(max(1, min(i + 1, closed)), b"\0" * 32))
        dfast.shutdown()
        r0 = m.reads
        d2 = L.LDevice(m, EK, VK, ML_DSA_44, n_max=20, s=4, fake=True)
        bounded = d2.stats["boot_reads"]
        r1 = m.reads
        ref, bad = L.fullscan_view(m)
        full = m.reads - r1
        rows.append(dict(B=B, NP=NP, P=P, bounded_reads=bounded, formula=B + NP + L.ACK_BLOCKS + (NP - 1).bit_length() + 1, fullscan_reads=full,
                         within_bound=bounded <= B + NP + L.ACK_BLOCKS + (NP - 1).bit_length() + 1,
                         equal=(d2.boot_view == ref), inconsistent=len(bad)))
    return rows

def fresh(cfg_policy="SAFE", mutant=None, B=5, NP=8, P=512, n=3, s=1):
    m = L.NandMedium(B + L.ACK_BLOCKS, NP, P)
    d = L.LDevice(m, EK, VK, ML_DSA_44, policy=cfg_policy, n_max=n, s=s, mutant=mutant)
    R = CachedR(DK, SK, ML_DSA_44)
    return m, d, R

def L4():
    m, d, R = fresh()
    for i in range(10):
        d.append_frame(b"a" * 64)
    ex = d.export(); W2, tip, sig = R.receive(ex)
    e0 = d.stats["erases"]
    res = {}
    vk2, sk2 = ML_DSA_44.keygen()
    forged = ML_DSA_44.sign(sk2, d.ack_message(W2, tip))
    res["forged_signature"] = d.receive_ack(W2, tip, forged)
    res["wrong_tip"] = d.receive_ack(W2, b"\0" * 32, ML_DSA_44.sign(SK, d.ack_message(W2, b"\0" * 32)))
    open_seg = d.last_seg
    tip_o = b"\1" * 32
    res["not_closed_segment"] = d.receive_ack(open_seg, tip_o, ML_DSA_44.sign(SK, d.ack_message(open_seg, tip_o)))
    res["erases_after_bad_acks"] = d.stats["erases"] - e0
    res["valid"] = d.receive_ack(W2, tip, sig)
    res["replayed"] = d.receive_ack(W2, tip, sig)
    return res

def L5():
    out = []
    for policy in ("SAFE", "RING"):
        m, d, R = fresh(policy, B=6, NP=8, P=512, n=3, s=2)
        for rnd in range(4):
            for i in range(25):
                d.append_frame(bytes([i]) * 80)
            d.shutdown()
            a = R.receive(d.export())
            if a: d.receive_ack(*a)
        out.append(dict(policy=policy, W=d.W, closed=d.closed_upto(), live_blocks=len(d.live),
                        block_openings=d.bseq, erases_total=sum(m.erase_count),
                        archive=len(R.archive), stats={k: (len(v) if isinstance(v, set) else v) for k, v in d.stats.items()}))
    return out

def L6():
    m = L.NandMedium(5 + L.ACK_BLOCKS, 8, 512)
    oracle = []
    d = L.LDevice(m, EK, VK, ML_DSA_44, n_max=4, s=1, oracle=oracle)
    R = CachedR(DK, SK, ML_DSA_44)
    maxck = 0
    for rnd in range(3):
        for i in range(12):
            d.append_frame(bytes([i]) * 64)
            maxck = max(maxck, d.ks.live_chain_keys())
        d.shutdown()
        a = R.receive(d.export())
        if a: d.receive_ack(*a)
    medium = b"".join(m.block_bytes(b) for b in range(m.B))
    hits = sum(1 for kind, v in oracle if v in medium)
    return dict(secrets_registered=len(oracle), key_values_found_on_medium=hits, max_chain_keys_at_observation=maxck)

def L7():
    """Each mutant must be detected by at least one check."""
    res = {}
    cfg_span = CONFIGS[2] if len(CONFIGS) > 2 else dict(name="c3-span", B=4, NP=8, P=256, n=40, s=3, L=40,
                                                       ops=[("F", 50), ("S",), ("C",), ("F", 45), ("C",), ("F", 30)])
    for mut, cfg in [("erase_before_k", CONFIGS[0]), ("reclaim_off_by_one", CONFIGS[0]),
                     ("boot_bs_only", CONFIGS[0]), ("head_by_position", CONFIGS[0]),
                     ("keep_covered_tail", CONFIGS[0])]:
        m, d, R, r = run_workload(cfg, mutant={mut})
        found = dict(erase_violations=len(r.erase_checks), mismatch=0, lost=0, inconsistent=0)
        for label, img, G, Rst in crash_variants(r.points, m):
            out = check_image(cfg, img, G, Rst, mutant={mut})
            found["mismatch"] += "boot_mismatch" in out
            found["lost"] += "lost" in out
            found["inconsistent"] += "inconsistent" in out
        found["detected"] = any(v for k, v in found.items() if k != "detected")
        res[mut] = found
    # no_ack_cap: ack for a not-yet-closed segment accepted
    m, d, R = fresh(mutant={"no_ack_cap"})
    for i in range(10):
        d.append_frame(b"a" * 64)
    o = d.last_seg; tip = b"\1" * 32
    acc = d.receive_ack(o, tip, ML_DSA_44.sign(SK, d.ack_message(o, tip)))
    res["no_ack_cap"] = dict(accepted_ack_for_open_segment=acc, detected=acc)
    return res

def fill_until_full(d, L_=80):
    n = 0
    while d.append_frame(b"z" * L_):
        n += 1
        if n > 10000:
            break
    return n

def L8():
    """Fill a SAFE medium completely (frame sizes 24..395 B, n in {1,3,20,50,1000}, s in {1,3}, three medium
    geometries, state after / just before the refused frame), then hold ONE contact and try to store 3 frames.  With the page-based reserve the device must always recover;
    with a byte-based reserve (z + P) or without the K part of the reserve a full head block can leave
    no room for K, the tail can never be reclaimed and the device stops storing data (deadlock)."""
    out = {}
    for mut in (None, {"no_seal_on_export"}, {"ack_in_log"}, {"ack_in_log", "byte_reserve"}, {"ack_in_log", "no_ack_reserve"}):
        dead, cases = [], 0
        for Lp in range(24, 400, 7):
            for n in (1, 3, 20, 50, 1000):
                for s_ in (1, 3):
                  for (B_, NP_, P_) in ((4, 8, 512), (3, 8, 512), (6, 4, 1024)):
                   m0 = L.NandMedium(B_ + L.ACK_BLOCKS, NP_, P_)
                   k = fill_until_full(L.LDevice(m0, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, mutant=mut, fake=True), Lp)
                   # two states of a full medium: after the refused frame (segment sealed) and just before
                   # it (the open segment may hold the tail block); contact happens in that state
                   for variant in ("after_refusal", "before_refusal"):
                    m = L.NandMedium(B_ + L.ACK_BLOCKS, NP_, P_)
                    d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, mutant=mut, fake=True)
                    if variant == "after_refusal":
                        fill_until_full(d, Lp)
                    else:
                        for _ in range(k):
                            d.append_frame(b"z" * Lp)
                    R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
                    a = R.receive(d.export())          # ONE contact must suffice (I8)
                    if a: d.receive_ack(*a)
                    stored = sum(d.append_frame(b"y" * Lp) for _ in range(3))
                    cases += 1
                    if stored == 0:
                        dead.append((Lp, n, s_, (B_, NP_, P_), variant))
        out["design" if mut is None else "+".join(sorted(mut))] = dict(cases=cases, deadlocked=len(dead), examples=dead[:4])
    return out

def L9():
    """Wear: erases per block opening over a long run with periodic contacts (fake crypto).
    Eager reclamation + known-clean soft state must give 1 erase per opening; the double_erase defect 2."""
    out = {}
    for mut in (None, {"double_erase"}):
        m = L.NandMedium(16 + L.ACK_BLOCKS, 16, 512)
        d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=10, s=2, mutant=mut, fake=True)
        R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
        for rnd in range(60):
            for i in range(40):
                d.append_frame(b"w" * 200)
            a = R.receive(d.export())
            if a: d.receive_ack(*a)
        out["known_clean" if mut is None else "double_erase"] = dict(openings=d.bseq, erases=sum(m.erase_count),
            erases_per_opening=round(sum(m.erase_count) / max(1, d.bseq), 3),
            log_erases_per_opening=round(sum(m.erase_count[:16]) / max(1, d.bseq), 3), area_erases=sum(m.erase_count[16:]),
            log_max_minus_min=max(m.erase_count[:16]) - min(m.erase_count[:16]),
            max_minus_min_erase_count=max(m.erase_count) - min(m.erase_count), dropped=d.stats["dropped"])
    return out

def L10(nwork=40, policy="SAFE"):
    """Randomised workloads (fake crypto, record lengths exact): random frame bursts, contacts with random
    byte limits (partial exports, i.e. arbitrary acknowledgment values), clean reboots, Delta_max ticks;
    every crash point and variant is checked as in L1."""
    rng = random.Random(7)
    tot = dict(workloads=0, images=0, mismatch=0, inconsistent=0, lost=0, boot_error=0, erase_violations=0, damaged_evicted_tail=0)
    for w in range(nwork):
        ops = []
        for _ in range(rng.randint(6, 12)):
            x = rng.random()
            if x < 0.55: ops.append(("F", rng.randint(1, 15)))
            elif x < 0.85: ops.append(("C", rng.choice([None, 500, 1500, 3000, 6000])))
            elif x < 0.95: ops.append(("B",))
            else: ops.append(("S",))
        ops = [o if o[0] != "C" or o[1] is not None else ("C",) for o in ops]
        NPP = rng.choice([(12, 256), (16, 256), (6, 512), (8, 512)])
        cfg = dict(name=f"r{w}", B=rng.choice([3, 4, 5]), NP=NPP[0], P=NPP[1],
                   n=rng.choice([1, 2, 3, 6, 20]), s=rng.choice([1, 2, 3]), L=rng.choice([24, 64, 150]),
                   delta=rng.choice([None, 3.0]), fake=True, ops=ops)
        m, d, R, r = run_workload(cfg, policy=policy)
        tot["workloads"] += 1
        tot["erase_violations"] += 0 if policy == "RING" else len(r.erase_checks)
        for label, img, G, Rst in crash_variants(r.points, m):
            res = check_image(cfg, img, G, Rst, policy=policy, evicted=d.stats["evicted_segs"], label=label)
            tot["images"] += 1
            for k in ("boot_mismatch", "inconsistent", "lost", "boot_error", "damaged_evicted_tail"):
                if k in res:
                    tot[{"boot_mismatch": "mismatch"}.get(k, k)] += 1
                    tot.setdefault("examples", []).append((cfg["name"], label, str(res)[:200])) if len(tot.get("examples", [])) < 4 else None
    return tot

SECOND = [("F", 5), ("C",), ("F", 4), ("S",)]

def second_session(cfg, img, G1, Rst, mutant=None, ops=SECOND):
    """Boot on a crash image and run a second session with a recorder; returns (m, d, R, recorder)."""
    m = L.NandMedium.from_snapshot(img, cfg["B"], cfg["NP"], cfg["P"], cfg.get("k", 2))
    R = L.TrustedR(DK, SK, ML_DSA_44, fake=True); R.W, R.tip, R.archive = Rst[0], Rst[1], dict.fromkeys(Rst[2])
    d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=cfg["n"], s=cfg["s"], mutant=mutant, fake=True)
    r = Recorder(m); r.R = R; r.dev = d; r.G = set(G1)
    for step, op in enumerate(ops):
        if op[0] == "F":
            for i in range(op[1]):
                d.append_frame(bytes([(200 + step * 7 + i) % 251]) * cfg["L"])
        elif op[0] == "C":
            a = R.receive(d.export())
            if a:
                d.receive_ack(*a)
        elif op[0] == "S":
            d.shutdown()
    r.G |= d.guaranteed
    return m, d, R, r

def L11(mutant=None, cfgs=None, first_labels=("torn-program", "torn-erase-first", "torn-erase-rest",
                                                "torn-erase-garbage", "after-program")):
    tot = dict(first_images=0, second_points=0, images=0, mismatch=0, inconsistent=0, lost=0, boot_error=0,
               erase_violations=0, resume_markers=0)
    examples = []
    cfgs = cfgs or [dict(c, fake=True) for c in CONFIGS]
    for cfg in cfgs:
        m, d, R, r = run_workload(cfg, policy="SAFE", mutant=mutant)
        for label1, img1, G1, Rst1 in crash_variants(r.points, m):
            if label1 not in first_labels:
                continue
            tot["first_images"] += 1
            try:
                m2, d2, R2, r2 = second_session(cfg, img1, G1, Rst1, mutant=mutant)
            except Exception as e:
                tot["boot_error"] += 1; continue
            tot["resume_markers"] += d2.stats.get("resume_markers", 0) if hasattr(d2, "stats") else 0
            tot["erase_violations"] += len(r2.erase_checks)
            tot["second_points"] += len(r2.points)
            final = [("final", m2.snapshot(), r2.G, (R2.W, R2.tip, frozenset(R2.archive)))]
            for label2, img2, G2, Rst2 in list(crash_variants(r2.points, m2, start=img1)) + final:
                res = check_image(cfg, img2, G2, Rst2, policy="SAFE", mutant=mutant, label=label2)
                tot["images"] += 1
                for k in ("boot_mismatch", "inconsistent", "lost", "boot_error"):
                    if k in res:
                        tot[{"boot_mismatch": "mismatch"}.get(k, k)] += 1
                        if len(examples) < 4:
                            examples.append((cfg["name"], label1, label2, str(res)[:160]))
    tot["examples"] = examples
    return tot

def _progress_after(img, geo, n, s_, Lp, Rst, mut, sessions=3):
    B_, NP_, P_ = geo
    m = L.NandMedium.from_snapshot(img, B_, NP_, P_)
    d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, mutant=mut, fake=True)
    R = L.TrustedR(DK, SK, ML_DSA_44, fake=True); R.W, R.tip, R.archive = Rst[0], Rst[1], dict.fromkeys(Rst[2])
    for _ in range(sessions):
        a = R.receive(d.export())
        if a: d.receive_ack(*a)
    return sum(d.append_frame(b"y" * Lp) for _ in range(3))

def L12(mut=None, torn_models=("half", "full")):
    """Progress (I7) under ONE crash during the contact on a full SAFE medium: crash images at every
    medium operation of the contact (export, seal, ACK, reclaim) and of the first post-contact frames;
    after reboot up to three further contacts are allowed; a case is a permanent stop if no frame is
    accepted."""
    out = {}
    for model in torn_models:
        tot, dead, ex = 0, 0, []
        for Lp in range(24, 400, 21):
            for n in (1, 3, 20, 50, 1000):
                for s_ in (1, 3):
                    for geo0 in ((4, 8, 512), (3, 8, 512), (6, 4, 1024)):
                        geo = (geo0[0] + L.ACK_BLOCKS, geo0[1], geo0[2])
                        m0 = L.NandMedium(*geo)
                        k = fill_until_full(L.LDevice(m0, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, mutant=mut, fake=True), Lp)
                        for variant in ("after_refusal", "before_refusal"):
                            m = L.NandMedium(*geo)
                            d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, mutant=mut, fake=True)
                            if variant == "after_refusal":
                                fill_until_full(d, Lp)
                            else:
                                for _ in range(k): d.append_frame(b"z" * Lp)
                            start = m.snapshot()
                            R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
                            rec = Recorder(m); rec.R = R; rec.dev = d
                            a = R.receive(d.export())
                            if a: d.receive_ack(*a)
                            for _ in range(3): d.append_frame(b"y" * Lp)
                            prev = start
                            for kind, info, snap, G, Rst in rec.points:
                                imgs = []
                                if kind == "program":
                                    b, p, data = info; P = len(data)
                                    t = [list(x) for x in prev]
                                    t[b][p] = (data[:P // 2] + bytes([0x5A]) * (P - P // 2)) if model == "half" else bytes([0x5A]) * P
                                    imgs = [t, snap]
                                elif kind == "erase_begin":
                                    t2 = [list(x) for x in snap]; t2[info] = [t2[info][0]] + [None] * (len(t2[info]) - 1)
                                    imgs = [snap, t2]
                                elif kind == "erase_end":
                                    imgs = [snap]
                                for img in imgs:
                                    tot += 1
                                    if _progress_after(img, geo, n, s_, Lp, Rst, mut) == 0:
                                        dead += 1
                                        if len(ex) < 3: ex.append((Lp, n, s_, geo0, kind))
                                prev = snap
        out[model] = dict(images=tot, permanent_stop=dead, examples=ex)
    return out



def L12s():
    """L12 variant: the active block of the
    acknowledgment area is full, so the ACK of the contact on a full medium forces an area block switch."""
    from collections import Counter
    res = Counter(); ex = []
    for model in ("half", "full"):
        for Lp in range(24, 400, 42):
            for n in (1, 3, 20):
                for s_ in (1, 3):
                    for geo0 in ((4, 8, 512), (3, 8, 512), (6, 4, 1024)):
                        geo = (geo0[0] + 2, geo0[1], geo0[2])
                        m = L.NandMedium(*geo)
                        d = L.LDevice(m, EK, VK, ML_DSA_44, policy="SAFE", n_max=n, s=s_, fake=True)
                        R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
                        guard = 0
                        while d.ack_page < geo[1] and guard < 500:
                            for _ in range(max(1, n)): d.append_frame(b"q" * Lp)
                            d.shutdown(); a = R.receive(d.export()); a and d.receive_ack(*a); guard += 1
                        if d.ack_page < geo[1]:
                            res["setup_fail"] += 1; continue
                        fill_until_full(d, Lp)
                        start = m.snapshot()
                        rec = Recorder(m); rec.R = R; rec.dev = d
                        a = R.receive(d.export()); a and d.receive_ack(*a)
                        for _ in range(3): d.append_frame(b"y" * Lp)
                        res[model + "_cases_with_switch"] += any(k == "erase_begin" and i >= geo0[0] for k, i, *_ in rec.points)
                        res[model + "_cases"] += 1
                        prev = start
                        for kind, info, snap, G, Rst in rec.points:
                            imgs = []
                            if kind == "program":
                                b, p, data = info; P = len(data); t = [list(x) for x in prev]
                                t[b][p] = (data[:P // 2] + b"\x5a" * (P - P // 2)) if model == "half" else b"\x5a" * P
                                imgs = [t, snap]
                            elif kind == "erase_begin":
                                for v in range(3):
                                    t2 = [list(x) for x in snap]; NPg = len(t2[info])
                                    t2[info] = [[t2[info][0]] + [None] * (NPg - 1), [None] + t2[info][1:], [b"\xa5" * geo[2]] + t2[info][1:]][v]
                                    imgs.append(t2)
                                imgs.append(snap)
                            elif kind == "erase_end":
                                imgs = [snap]
                            for img in imgs:
                                res[model + "_images"] += 1
                                if _progress_after(img, geo, n, s_, Lp, Rst, None) == 0:
                                    res[model + "_stop"] += 1
                                    if len(ex) < 3: ex.append((model, Lp, n, s_, geo0, kind))
                            prev = snap
    out = dict(res); out["examples"] = ex
    return out

# ---------------------------------------------------------------- L13: acknowledgment area with block switches
class _RecW(Recorder):
    """Recorder that also tracks the largest W the device holds as durable (W_dur) at any erase; erases of
    log blocks are additionally checked against the full-scan W by Recorder.check_erase (I4)."""
    def __init__(self, m, w0=0):
        super().__init__(m); self.wc = w0; self.wcs = []
    def hook(self, kind, info):
        if kind == "erase_begin" and self.dev is not None:
            self.wc = max(self.wc, self.dev.W_dur)     # the device claims this W is on the medium
        super().hook(kind, info)
        if kind != "sync_done":
            self.wcs.append(self.wc)

_NV = {"program": 2, "erase_begin": 4, "erase_end": 1}

def _area_check(img, cfg, wc, k):
    """Invariant A: the bounded area reading equals the full reading, is >= every W an erase relied on,
    and >= BS.W of every block of the chain."""
    m = L.NandMedium.from_snapshot(img, cfg["B"], cfg["NP"], cfg["P"], k)
    Wb = L.read_ack_area(m)[0]; Wf = L.read_ack_area_full(m)
    bad = []
    if Wb != Wf: bad.append(("bounded!=full", Wb, Wf))
    if Wf < wc: bad.append(("W_area<relied", Wf, wc))
    summ = {b: L.dec_bs(m.read(b, 0), 0) for b in range(L.log_blocks(m))}
    summ = {b: x for b, x in summ.items() if x}
    for b, _, _ in L.log_chain(summ, L.log_blocks(m)):
        if summ[b]["W"] > Wf: bad.append(("BS.W>W_area", b))
    return bad

def _switch_workloads():
    out = []
    for (NP, P, BL, n, s_, Lp, cyc, rb) in [(4, 512, 4, 1, 1, 64, 18, 0), (4, 512, 3, 2, 1, 100, 16, 3),
                                           (6, 512, 4, 3, 2, 64, 20, 5), (4, 512, 5, 1, 1, 40, 22, 4)]:
        ops = []
        for i in range(cyc):
            ops += [("F", 3), ("C",)]
            if rb and i % rb == rb - 1: ops.append(("B",))
        for k in (2, 3):
            out.append(dict(name=f"sw{NP}-{BL}-k{k}", B=BL, NP=NP, P=P, n=n, s=s_, L=Lp, ops=ops, k=k, fake=True))
    return out

def L13(mut=None, double=True):
    """ACK-area switches under single and double faults (both torn-page models), plus invariant A."""
    res = {}
    global TORN
    for model in ("half", "full"):
        TORN = model
        c = dict(single=0, single_bad=0, double=0, double_bad=0, area_erases=0, erase_violations=0, ex=[])
        for cfg in _switch_workloads():
            k = cfg["k"]
            m = L.NandMedium(cfg["B"] + k, cfg["NP"], cfg["P"], k)
            R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
            rec = _RecW(m); rec.R = R
            mk = lambda mm: L.LDevice(mm, EK, VK, ML_DSA_44, n_max=cfg["n"], s=cfg["s"], fake=True, mutant=mut)
            d = mk(m); rec.dev = d
            for op in cfg["ops"]:
                if op[0] == "F":
                    for i in range(op[1]): d.append_frame(bytes([i]) * cfg["L"])
                elif op[0] == "C":
                    a = R.receive(d.export()); a and d.receive_ack(*a)
                else:
                    rec.G |= d.guaranteed; d = mk(m); rec.dev = d
            rec.G |= d.guaranteed
            c["area_erases"] += sum(1 for kd, i, *_ in rec.points if kd == "erase_begin" and i >= L.log_blocks(m))
            c["erase_violations"] += len(rec.erase_checks)
            wcs = [w for (kd, *_), w in zip(rec.points, rec.wcs) for _ in range(_NV[kd])]
            for idx, ((lab, img, G, Rst), wc) in enumerate(zip(crash_variants(rec.points, m), wcs)):
                c["single"] += 1
                bad = _area_check(img, cfg, wc, k); ci = check_image(cfg, img, G, Rst, label=lab, mutant=mut)
                bad = bad + ([ci] if ci else [])
                if bad:
                    c["single_bad"] += 1
                    if len(c["ex"]) < 3: c["ex"].append((cfg["name"], lab, str(bad)[:120]))
                if not double or idx % 3 or lab in ("before-erase", "after-erase"):
                    continue
                m2 = L.NandMedium.from_snapshot(img, cfg["B"], cfg["NP"], cfg["P"], k)
                R2 = L.TrustedR(DK, SK, ML_DSA_44, fake=True); R2.W, R2.tip, R2.archive = Rst[0], Rst[1], dict.fromkeys(Rst[2])
                r2 = _RecW(m2, w0=wc); r2.R = R2; r2.G = set(G)
                d2 = mk(m2); r2.dev = d2
                for _ in range(6):
                    for i in range(3): d2.append_frame(bytes([100 + i]) * cfg["L"])
                    a = R2.receive(d2.export()); a and d2.receive_ack(*a)
                r2.G |= d2.guaranteed
                c["erase_violations"] += len(r2.erase_checks)
                wcs2 = [w for (kd, *_), w in zip(r2.points, r2.wcs) for _ in range(_NV[kd])]
                for (l2, img2, G2, Rst2), w2 in zip(crash_variants(r2.points, m2, start=img), wcs2):
                    c["double"] += 1
                    bad = _area_check(img2, cfg, w2, k); ci = check_image(cfg, img2, G2, Rst2, label=l2, mutant=mut)
                    bad = bad + ([ci] if ci else [])
                    if bad:
                        c["double_bad"] += 1
                        if len(c["ex"]) < 3: c["ex"].append((cfg["name"], lab, l2, str(bad)[:120]))
        res[model] = c
    TORN = "half"
    return res

def L14():
    """Wear of the acknowledgment area with lazy persistence and FREQUENT sessions (a session after every
    1, 3 or 10 frames, one frame per segment), plus a regression for a lost pending ACK after reboot with
    byte-limited exports."""
    out = []
    for (BL, NP, P, k) in [(16, 64, 2048, 2), (40, 16, 2048, 3)]:
        for every in (1, 3, 10):
            m = L.NandMedium(BL + k, NP, P, k)
            d = L.LDevice(m, EK, VK, ML_DSA_44, n_max=1, s=1, fake=True)
            R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
            contacts = 0
            for i in range(20000):
                d.append_frame(b"w" * 24)
                if i % every == every - 1:
                    a = R.receive(d.export()); contacts += 1
                    if a: d.receive_ack(*a)
            out.append(dict(BL=BL, NP=NP, k=k, frames_per_session=every, sessions=contacts, acks_verified=d.stats["acks"],
                            ack_pages=d.stats.get("area_erases", 0) * NP + d.ack_page, openings=d.bseq,
                            max_log_erases=max(m.erase_count[:BL]), max_area_erases=max(m.erase_count[BL:]),
                            dropped=d.stats["dropped"]))
    # regression: accepted ACK lost at reboot, then byte-limited exports on a full SAFE medium
    m = L.NandMedium(6 + 2, 16, 512, 2)
    d = L.LDevice(m, EK, VK, ML_DSA_44, n_max=1, s=1, fake=True); R = L.TrustedR(DK, SK, ML_DSA_44, fake=True)
    for i in range(3): d.append_frame(b"a" * 24)
    a = R.receive(d.export()); d.receive_ack(*a)
    d = L.LDevice(m, EK, VK, ML_DSA_44, n_max=1, s=1, fake=True)
    while d.append_frame(b"c" * 24): pass
    progress = False
    for _ in range(6):
        a = R.receive(d.export(limit_bytes=2700))
        if a: d.receive_ack(*a)
        if d.append_frame(b"c" * 24):
            progress = True; break
    out.append(dict(regression_lost_pending_ack_progress=progress))
    return out

if __name__ == "__main__":
    t0 = time.time()
    RESULTS["L1_SAFE"] = L1_L2("SAFE"); print("L1", json.dumps({k: v for k, v in RESULTS["L1_SAFE"].items() if k not in ("per_config",)}, default=str)[:1500])
    RESULTS["L2_RING"] = L1_L2("RING"); print("L2", json.dumps({k: v for k, v in RESULTS["L2_RING"].items() if k not in ("per_config",)}, default=str)[:1500])
    RESULTS["L3_boot"] = L3(); print("L3", RESULTS["L3_boot"])
    RESULTS["L4_acks"] = L4(); print("L4", RESULTS["L4_acks"])
    RESULTS["L5_liveness"] = L5(); print("L5", RESULTS["L5_liveness"])
    RESULTS["L6_article1"] = L6(); print("L6", RESULTS["L6_article1"])
    RESULTS["L7_mutants"] = L7(); print("L7", RESULTS["L7_mutants"])
    RESULTS["L8_reserve"] = L8(); print("L8", RESULTS["L8_reserve"])
    RESULTS["L9_wear"] = L9(); print("L9", RESULTS["L9_wear"])
    RESULTS["L10_random_SAFE"] = L10(40, "SAFE"); print("L10 SAFE", RESULTS["L10_random_SAFE"])
    RESULTS["L10_random_RING"] = L10(40, "RING"); print("L10 RING", RESULTS["L10_random_RING"])
    RESULTS["L11_double_fault"] = L11(); print("L11", RESULTS["L11_double_fault"])
    RESULTS["L11_mutant_no_resume_marker"] = L11(mutant={"no_resume_marker"}, cfgs=[dict(CONFIGS[0], fake=True)],
                                                 first_labels=("torn-program",))
    print("L11 mutant no_resume_marker", {k: v for k, v in RESULTS["L11_mutant_no_resume_marker"].items() if k != "examples"})
    RESULTS["L12_progress_crash"] = L12(); print("L12 design", RESULTS["L12_progress_crash"])
    RESULTS["L12_progress_crash_ack_in_log"] = L12({"ack_in_log"}); print("L12 ack_in_log", RESULTS["L12_progress_crash_ack_in_log"])
    RESULTS["L12s_progress_crash_area_switch"] = L12s(); print("L12s", RESULTS["L12s_progress_crash_area_switch"])
    RESULTS["L13_area_switch"] = L13(); print("L13 design", RESULTS["L13_area_switch"])
    for mu in ("erase_active", "pick_first"):
        RESULTS["L13_mutant_" + mu] = L13({mu}, double=False); print("L13 mutant", mu, RESULTS["L13_mutant_" + mu])
    RESULTS["L14_area_wear"] = L14(); print("L14", RESULTS["L14_area_wear"])
    # torn page entirely unreadable (stricter model)
    TORN = "full"
    RESULTS["L1_SAFE_fulltorn"] = {k: v for k, v in L1_L2("SAFE").items() if k not in ("per_config", "examples", "by_label")}; print("L1 full-torn", RESULTS["L1_SAFE_fulltorn"])
    RESULTS["L10_SAFE_fulltorn"] = {k: v for k, v in L10(40, "SAFE").items() if k != "examples"}; print("L10 SAFE full-torn", RESULTS["L10_SAFE_fulltorn"])
    RESULTS["L11_fulltorn"] = {k: v for k, v in L11().items() if k != "examples"}; print("L11 full-torn", RESULTS["L11_fulltorn"])
    TORN = "half"
    RESULTS["elapsed_s"] = round(time.time() - t0, 1)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results", "lifecycle_tests.json")
    json.dump(RESULTS, open(out, "w"), indent=1, default=str, ensure_ascii=False)
    print("elapsed", RESULTS["elapsed_s"])
