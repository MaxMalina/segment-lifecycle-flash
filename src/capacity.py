"""Capacity model of article 2 and its check against the prototype (fake crypto, exact record lengths).

Single source of every number used in the article.  Run: python capacity.py > ../results/capacity.txt

Notation (article 2):
  B blocks, N_p pages per block, P page size, E = N_p * P
  |H| header, f frame overhead, z closing record (article 1), b = 65 block summary, k = 45 ack record
  p_seg(L, n, s)   pages occupied by a segment of n frames, sync every s frames (article 1, eq. (10))
  eta_P = p_seg * P / (n * L)                      medium bytes per plaintext byte (article 1)
  delta_B          pages per block lost to the block structure (summary, forced sync, block end)
  E_eff = (N_p - delta_B) * P                      usable bytes per block
  w = eta_P * lambda                               medium consumption rate, bytes/s
  beta_open = ceil(S_seg / E_eff) + 1              blocks that stay live after a complete contact
  B_L = B - k log blocks, k = max(2, ceil(B/(N_p+1))) blocks of the acknowledgment area
  T_auto  = (B_L - beta_open) * E_eff / w          autonomy (SAFE): time without contact without loss
  T_ret >= (B - 2) E_eff / w                       retention window (RING), checked by simulation
  T_life  = N_PE * E_eff / w * min(B_L / c_e, k*Np)  time to N_PE erase cycles (log vs ACK area)
  boot reads: <= B_L + N_p + k + ceil(log2 N_p) + 1 (bounded) vs B * N_p (full scan)
"""
import math, os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lifecycle as L
import pqstore_article1 as a1

F_OVH, Z_LEN = a1.F_OVH, a1.Z_LEN
HLEN = {"ML-KEM-512": 849, "ML-KEM-768": 1169, "ML-KEM-1024": 1649}
H768 = HLEN["ML-KEM-768"]
BS, KL = L.BS_LEN, L.K_LEN


def p_seg(Lf, n, s, P, H=H768):
    r = n % s
    return math.ceil(H / P) + (n // s) * math.ceil(s * (Lf + F_OVH) / P) + math.ceil((r * (Lf + F_OVH) + Z_LEN) / P)


def eta_P(Lf, n, s, P, H=H768):
    return p_seg(Lf, n, s, P, H) * P / (n * Lf)


def delta_B_bound(Lf, P, H=H768):
    """Estimate of pages per block lost to block structure:
    the summary occupies (part of) the first page (1 page), and at the block end fewer pages than the
    largest unit that must fit in one block stay unused.  That unit is a single record (H, F or Z) or
    the header together with the first frame (a segment is opened only if H + first frame fit):
    delta_B = 1 + max(ceil(|H|/P) + ceil((L+f)/P) - 1, ceil(max(L+f, z)/P))."""
    return 1 + max(math.ceil(H / P) + math.ceil((Lf + F_OVH) / P) - 1, math.ceil(max(Lf + F_OVH, Z_LEN) / P))


def model(B, Np, P, Lf, n, s, lam, H=H768, delta=None, NPE=None, ce=1.0):
    E = Np * P
    dB = delta_B_bound(Lf, P, H) if delta is None else delta
    Eeff = (Np - dB) * P
    eta = eta_P(Lf, n, s, P, H)
    w = eta * lam
    Sseg = p_seg(Lf, n, s, P, H) * P
    beta_open = math.ceil(Sseg / Eeff) + 1
    k = L.ack_blocks_for(B, Np)       # acknowledgment area: k = max(2, ceil(B/(Np+1))) blocks
    BL = B - k                        # log blocks
    nb = BL + Np + k + (Np - 1).bit_length() + 1      # summaries + head + area first pages + binary search
    out = dict(E=E, delta_B=dB, E_eff=Eeff, eta_P=eta, w=w, S_seg=Sseg, beta_open=beta_open, B_log=BL, ack_k=k,
               T_auto=(BL - beta_open) * Eeff / w, T_ret_lo=(BL - 2) * Eeff / w, T_ret_hi=BL * Eeff / w,
               boot_bounded=nb, boot_full=B * Np, boot_speedup=B * Np / nb)
    if NPE:
        # log wear: B_L blocks, c_e erases per opening; area wear: with lazy ACK persistence at most one
        # ACK page per reclamation event, i.e. per log block opening, so k*Np pages per area cycle
        out["T_life_log"] = NPE * BL * Eeff / (ce * w)
        out["T_life_area"] = NPE * k * Np * Eeff / w
        out["T_life"] = min(out["T_life_log"], out["T_life_area"])
    return out


def best_s(Lf, n, P, s_max):
    return min(range(1, s_max + 1), key=lambda s: (eta_P(Lf, n, s, P), -s))


# ---------------------------------------------------------------------------- simulation
def simulate_autonomy(B, Np, P, Lf, n, s, lam, delta_max=None):
    """Fill an empty medium after a complete contact with no further contact (SAFE); return the time
    of the first dropped frame, the measured delta_B, erase counts and boot reads."""
    t = [0.0]
    m = L.NandMedium(B, Np, P, L.ack_blocks_for(B, Np))
    d = L.LDevice(m, None, None, None, policy="SAFE", n_max=n, s=s, delta_max=delta_max,
                  clock=lambda: int(t[0]), fake=True)
    R = L.TrustedR(None, None, None, fake=True)
    dt = Lf / lam
    # warm-up: one full lap with a contact at the end so that the measurement starts from the
    # steady state "complete contact just happened" (open segment possibly spanning blocks)
    frames = 0
    while d.bseq < B + 2:
        t[0] += dt; d.tick(); d.append_frame(b"x" * Lf); frames += 1
        if frames % 50 == 0:
            a = R.receive(d.export());  a and d.receive_ack(*a)
    a = R.receive(d.export())
    if a: d.receive_ack(*a)
    t0 = t[0]; open0 = d.bseq
    pages0 = sum(1 for b in range(B) for p in range(Np) if m.pages[b][p] is not None)
    stored = 0
    while True:
        t[0] += dt; d.tick()
        if not d.append_frame(b"x" * Lf):
            break
        stored += 1
    T_meas = t[0] - t0 - dt
    # measured delta_B: pages per opened block not used by segment data, from exact page accounting
    blocks_opened = d.bseq - open0
    seg_pages_written = stored / n * p_seg(Lf, n, s, P)
    r0 = m.reads
    d2 = L.LDevice(m, None, None, None, policy="SAFE", n_max=n, s=s, fake=True)
    boot_reads = d2.stats["boot_reads"]
    return dict(T_meas=T_meas, frames=stored, blocks_opened=blocks_opened, live_after_contact=None,
                boot_reads=boot_reads, erases=sum(m.erase_count))


def simulate_retention(B, Np, P, Lf, n, s, lam, laps=4, samples=60):
    """RING policy, no contact at all: after `laps` laps sample the retention window (span of frames
    still on the medium * frame interval) at regular moments; return (min, max) in seconds."""
    t = [0.0]; m = L.NandMedium(B, Np, P, L.ack_blocks_for(B, Np))
    d = L.LDevice(m, None, None, None, policy="RING", n_max=n, s=s, clock=lambda: int(t[0]), fake=True)
    dt = Lf / lam
    while d.bseq < laps * B:
        t[0] += dt; d.append_frame(b"x" * Lf)
    per = max(1, int(B * (Np * P) / (Lf * samples)))
    vals = []
    for k in range(samples * per):
        t[0] += dt; d.append_frame(b"x" * Lf)
        if k % per == 0:
            fr = 0
            for b, _, _ in d.live:
                _, recs, _ = L.parse_block(m.block_bytes(b), P)
                fr += sum(1 for _, kind, _ in recs if kind == "F")
            fr += sum(1 for _ in d.g_pending) if False else 0
            vals.append(fr * dt)
    return min(vals), max(vals)


def measure_delta(B, Np, P, Lf, n, s, lam):
    """Pages per opened block not explained by segment pages: (pages available after a complete
    contact - pages of segments written until the first drop, by p_seg) / blocks used."""
    t = [0.0]; m = L.NandMedium(B, Np, P, L.ack_blocks_for(B, Np))
    d = L.LDevice(m, None, None, None, policy="SAFE", n_max=n, s=s, clock=lambda: int(t[0]), fake=True)
    R = L.TrustedR(None, None, None, fake=True); dt = Lf / lam; fr = 0
    while d.bseq < B + 2:
        t[0] += dt; d.append_frame(b"x" * Lf); fr += 1
        if fr % 50 == 0:
            a = R.receive(d.export()); a and d.receive_ack(*a)
    a = R.receive(d.export()); a and d.receive_ack(*a)
    avail = (B - len(d.live)) * Np + (Np - d.cur_page)
    st = 0
    while d.append_frame(b"x" * Lf):
        st += 1
    used_blocks = B - len(d.live) + 1
    return (avail - st / n * p_seg(Lf, n, s, P)) / used_blocks, used_blocks


if __name__ == "__main__":
    print("== Format constants ==")
    print("f =", F_OVH, " z =", Z_LEN, " |H| =", HLEN, " block summary b =", BS, " ack record k =", KL)
    out = {}

    # --- scenario 1: telemetry of article 1, raw NAND P = 2048 (feasible configuration of article 1)
    lam1 = 640.0
    P, Np = 2048, 64
    L1, n1 = 1024, 37                 # article 1: L = 1024, n_eff = min(n_max, floor(lambda_F * 60)) = 37
    s1 = best_s(L1, n1, P, 14)        # article 1: s <= 14 for D_max = 16 KiB
    print("\n== Scenario 1 (telemetry, article 1): L=%d n=%d s=%d eta_P=%.3f p_seg=%d pages" %
          (L1, n1, s1, eta_P(L1, n1, s1, P), p_seg(L1, n1, s1, P)))
    for name, B in [("128 MiB", 1024), ("512 MiB", 4096), ("1 GiB", 8192)]:
        r = model(B, Np, P, L1, n1, s1, lam1, NPE=1e5)
        out[("S1", name)] = r
        print(f"  {name:8s} B={B:5d} delta_B<={r['delta_B']} E_eff={r['E_eff']} w={r['w']:.1f} B/s "
              f"beta_open={r['beta_open']} T_auto={r['T_auto']/3600:.1f} h T_ret=[{r['T_ret_lo']/3600:.1f},{r['T_ret_hi']/3600:.1f}] h "
              f"T_life(N_PE=1e5)={r['T_life']/3600/24/365:.0f} yr boot {r['boot_bounded']} vs {r['boot_full']} ({r['boot_speedup']:.1f}x)")

    # --- scenario 2: high-rate stream (assumed parameters): 256 KiB/s, frames of 8153 B (L+f = 4 pages),
    #     exposure X+ = 256 KiB -> n = 32, D_max = 64 KiB -> s <= 8
    lam2 = 256 * 1024.0
    L2, n2 = 8192 - F_OVH, 32
    s2 = best_s(L2, n2, P, 8)
    print("\n== Scenario 2 (high-rate stream, assumed): L=%d n=%d s=%d eta_P=%.4f p_seg=%d pages" %
          (L2, n2, s2, eta_P(L2, n2, s2, P), p_seg(L2, n2, s2, P)))
    for name, B in [("128 MiB", 1024), ("512 MiB", 4096), ("1 GiB", 8192), ("4 GiB", 32768)]:
        for NPE in (1e5, 3e3):
            r = model(B, Np, P, L2, n2, s2, lam2, NPE=NPE)
            r2 = model(B, Np, P, L2, n2, s2, lam2, NPE=NPE, ce=2.0)
            out[("S2", name, NPE)] = r
            print(f"  {name:8s} N_PE={NPE:>6.0f} T_auto={r['T_auto']/60:.1f} min  T_life={r['T_life']/3600/24:.1f} d "
                  f"(double erase: {r2['T_life']/3600/24:.1f} d)  boot {r['boot_bounded']} vs {r['boot_full']}")

    # --- autonomy: formula vs simulation (smaller media, fake crypto)
    print("\n== T_auto: formula (lower bound) vs simulation ==")
    rows = []
    for (B, Np_, P_, Lf, n, s, lam) in [(32, 64, 2048, L1, n1, s1, 640.0), (64, 64, 2048, L1, n1, s1, 640.0),
                                        (48, 64, 2048, 480, 20, 4, 640.0), (512, 16, 2048, L2, n2, s2, lam2), (256, 64, 2048, L2, n2, s2, lam2),
                                        (64, 32, 512, 200, 10, 2, 640.0), (64, 20, 256, 1024, 1, 1, 640.0)]:
        sim = simulate_autonomy(B, Np_, P_, Lf, n, s, lam)
        f = model(B, Np_, P_, Lf, n, s, lam)
        f0 = model(B, Np_, P_, Lf, n, s, lam, delta=0)
        rows.append((B, Np_, P_, Lf, n, s, f["T_auto"], sim["T_meas"], f0["T_auto"] + 2 * f0["E_eff"] / f0["w"]))
        print(f"  B={B} N_p={Np_} P={P_} L={Lf} n={n} s={s}: formula>= {f['T_auto']:.0f} s, simulated {sim['T_meas']:.0f} s, "
              f"ratio {sim['T_meas']/f['T_auto']:.3f}; delta_B={f['delta_B']}; boot reads {sim['boot_reads']} (bound {f['boot_bounded']})")
    print("\n== T_ret (RING, no contact): formula lower bound (B_L-2)E_eff/w vs simulated min..max ==")
    for (B, Np_, P_, Lf, n, s, lam) in [(32, 64, 2048, L1, n1, s1, 640.0), (48, 64, 2048, 480, 20, 4, 640.0),
                                        (64, 32, 512, 200, 10, 2, 640.0), (64, 20, 256, 1024, 1, 1, 640.0),
                                        (128, 16, 2048, L2, n2, s2, lam2)]:
        f = model(B, Np_, P_, Lf, n, s, lam)
        lo, hi = simulate_retention(B, Np_, P_, Lf, n, s, lam)
        print(f"  B={B} N_p={Np_} P={P_} L={Lf} n={n} s={s}: formula>= {f['T_ret_lo']:.0f} s, simulated {lo:.0f}..{hi:.0f} s, "
              f"min ratio {lo/f['T_ret_lo']:.3f}")
    json.dump({str(k): v for k, v in out.items()}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results", "capacity.json"), "w"), indent=1)
