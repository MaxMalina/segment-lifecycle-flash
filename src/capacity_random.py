"""Random configurations: simulated autonomy / lower bound (7)."""
import random, time, math
import capacity as C
rng = random.Random(2026); t0 = time.time(); rows = []
seen=set()
while len(seen) < 400:
    P = rng.choice([256, 512, 1024, 2048]); Np = rng.choice([8, 12, 16, 20, 32, 64])
    Lf = rng.choice([24, 64, 100, 200, 480, 1000, 1024, 1500, 2000, 4000, 8153])
    n = rng.choice([1, 2, 3, 5, 10, 20, 37, 64]); s = rng.choice([1, 2, 3, 4, 8, 13]); s = min(s, n)
    B = rng.choice([8, 12, 16, 24, 32])
    if (P,Np,Lf,n,s,B) in seen: continue
    seen.add((P,Np,Lf,n,s,B))
    dB = C.delta_B_bound(Lf, P)
    if dB >= Np or Lf + 39 + 65 > Np * P - 65 or C.p_seg(Lf, n, s, P) * P > (Np - dB) * P * (B - 5): continue
    lam = 1000.0
    mo = C.model(B, Np, P, Lf, n, s, lam)
    if mo["T_auto"] <= 0: continue
    try:
        sim = C.simulate_autonomy(B, Np, P, Lf, n, s, lam)
    except Exception as e:
        rows.append(("ERR", B, Np, P, Lf, n, s, repr(e)[:60])); continue
    rows.append((sim["T_meas"] / mo["T_auto"], B, Np, P, Lf, n, s, dB))
ok = [r for r in rows if r[0] != "ERR"]
ok.sort()
print("configs", len(ok), "errors", len(rows) - len(ok))
print("min ratios:", [tuple(round(x, 3) if isinstance(x, float) else x for x in r) for r in ok[:6]])
print("max ratios:", [round(r[0], 2) for r in ok[-5:]])
print("below 1:", sum(1 for r in ok if r[0] < 1))
print([r for r in rows if r[0] == "ERR"][:3])
import statistics
rs=[r[0] for r in ok]; print("unique", len(rs), "median", round(statistics.median(rs),3), ">1.2:", sum(x>1.2 for x in rs), ">2:", sum(x>2 for x in rs))
print("examples >2:", [tuple(r[1:]) for r in ok if r[0]>2][:5])
