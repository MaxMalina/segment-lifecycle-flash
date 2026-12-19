# Segment lifecycle in flash storage without local decryption

Prototype, tests and capacity model accompanying the article
«Програмні методи керування життєвим циклом сегментів захищеного флешсховища без локального розшифрування»
(Software Methods for Segment Lifecycle Management in Secure Flash Storage Without Local Decryption), M. Gromov.

The storage architecture this work extends is described in:
Gromov, M. and Shaina, O. (2026) *Smart Technologies: Industrial and Civil Engineering*, 6(19), pp. 59–73.
https://doi.org/10.32347/st.2026.6.1206

## Contents

| Path | Purpose |
|---|---|
| `src/pqstore_article1.py` | Record format and key schedule of the base architecture (ML-KEM-768, HKDF, AES-GCM) |
| `src/lifecycle.py` | Emulated NAND medium, circular log with block summaries, acknowledgment area with lazy persistence, bounded boot, export / acknowledgment / reclamation, full-scan reference boot |
| `src/test_lifecycle.py` | Tests L1–L14: single and double fault injection, differential boot, durability, progress, seeded defects, wear |
| `src/capacity.py` | Capacity model (autonomy, retention, lifetime, boot reads) and its check by simulation; every number in Table 2 |
| `src/capacity_random.py` | Simulation vs lower bound on random configurations |
| `src/figures.py` | Figures 1–2 |
| `results/` | Raw outputs of the runs reported in the article |
| `figures/` | Rendered figures |

## Running

Python ≥ 3.11.

```
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cd src
python test_lifecycle.py            # full run (several minutes); writes ../results/lifecycle_tests.json
python test_lifecycle.py --quick    # reduced run
python capacity.py > ../results/capacity.txt
python capacity_random.py > ../results/capacity_random.txt
python figures.py ../figures
```

Random seeds are fixed (scenarios: 7; keys: 20261218). The pure-Python ML-KEM / ML-DSA
implementations (kyber-py, dilithium-py) are educational and are used only to exercise the protocol;
they are not constant-time and must not be used in production.

## Scope

The medium is emulated (two torn-page models); bad blocks, MLC disturbance and unstable reads are
not modeled, and boot cost is counted in page reads, not measured on a microcontroller.

## License

MIT (see `LICENSE`).
