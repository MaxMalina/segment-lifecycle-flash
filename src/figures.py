"""Figures of article 2 (state model, circular log layout)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import os, sys
OUT = sys.argv[1]
plt.rcParams["font.family"] = "DejaVu Sans"

def box(ax, x, y, w, h, text, fc="#ffffff", ec="#222222", lw=1.2, dashed=False, fs=9):
    p = FancyBboxPatch((x - w/2, y - h/2), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                       fc=fc, ec=ec, lw=lw, ls="--" if dashed else "-")
    ax.add_patch(p); ax.text(x, y, text, ha="center", va="center", fontsize=fs)

def arrow(ax, a, b, text="", rad=0.0, fs=7.5, off=(0, 0.12), ls="-"):
    ar = FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=11, lw=1.0, color="#222222",
                         connectionstyle=f"arc3,rad={rad}", ls=ls)
    ax.add_artist(ar)
    if text:
        ax.text((a[0]+b[0])/2 + off[0], (a[1]+b[1])/2 + off[1], text, ha="center", va="center", fontsize=fs,
                bbox=dict(fc="white", ec="none", pad=0.5))

# ---------------- Fig. 1: extended segment lifecycle
fig, ax = plt.subplots(figsize=(7.2, 3.9)); ax.set_xlim(0, 12); ax.set_ylim(-0.7, 5.4); ax.axis("off")
ax.add_patch(FancyBboxPatch((0.15, 2.45), 4.6, 2.75, boxstyle="round,pad=0.02", fc="#f2f2f2", ec="#999999", lw=0.8))
ax.text(2.45, 4.95, "запис сегмента (Gromov and Shaina, 2026)", fontsize=6.8, ha="center", color="#555555")
box(ax, 1.2, 4.15, 1.6, 0.55, "OPENING", fs=8.5)
box(ax, 3.6, 4.15, 1.4, 0.55, "OPEN", fs=8.5)
box(ax, 1.2, 3.0, 1.6, 0.55, "SEALED", fc="#e8e8e8", fs=8.5)
box(ax, 3.6, 3.0, 1.9, 0.55, "ABANDONED", fc="#e8e8e8", fs=8.5)
arrow(ax, (2.0, 4.15), (2.9, 4.15))
arrow(ax, (3.2, 3.87), (1.6, 3.28), "Z", off=(-0.2, 0.18))
arrow(ax, (3.85, 3.87), (3.85, 3.28), "збій,\nAbort", off=(0.55, 0.0))
box(ax, 6.9, 3.0, 1.9, 0.55, "EXPORTED*", dashed=True, fs=8.5)
box(ax, 10.0, 3.0, 1.9, 0.6, "ACKED\n(i ≤ W)", fc="#e8e8e8", fs=8.5)
ax.add_patch(FancyBboxPatch((4.3, 0.35), 7.0, 1.15, boxstyle="round,pad=0.02", fc="none", ec="#777777", lw=0.8, ls=":"))
ax.text(8.2, 1.32, "RELEASED (i ≤ W): проєкція на пристрої", fontsize=7, ha="center", color="#555555")
box(ax, 9.95, 0.8, 2.55, 0.55, "RECLAIMED\n(стерто після ACK)", fs=8)
box(ax, 5.6, 0.8, 2.3, 0.55, "EVICTED\n(стерто без ACK)", fs=8)
arrow(ax, (4.55, 3.0), (5.95, 3.0), "Export", off=(0, 0.2))
arrow(ax, (1.2, 2.72), (6.3, 2.72), "", rad=0.25)
arrow(ax, (7.85, 3.0), (9.05, 3.0), "ACK(W)", off=(0, 0.3))
arrow(ax, (10.0, 2.7), (10.0, 1.1), "Erase(β):\nls(succ β) ≤ W", off=(1.05, 0.15))
arrow(ax, (6.9, 2.72), (6.0, 1.1), "", ls="--")
arrow(ax, (1.0, 2.72), (4.45, 0.9), "", rad=0.2, ls="--")
ax.text(2.0, 0.65, "Erase(β) за політики\nкругового перезапису", fontsize=7, ha="center", color="#222222")
ax.text(0.2, 0.05, "* EXPORTED є оперативним станом, після збою експорт повторюється від W + 1.", fontsize=6.8, ha="left", color="#333333")
ax.text(0.2, -0.22, "DISCARDED (заголовок не синхронізовано) на носії не відображається.", fontsize=6.8, ha="left", color="#333333")
ax.text(0.2, -0.49, "ACKED і RELEASED обчислюються з W і журналу. Для EVICTED до переходу W за розрив i > W. RECLAIMED і EVICTED розрізняє архів R.", fontsize=6.8, ha="left", color="#333333")
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig1_lifecycle.png"), dpi=300, bbox_inches="tight", pad_inches=0.03); plt.close(fig)

# ---------------- Fig. 2: circular log over erase blocks
fig, ax = plt.subplots(figsize=(7.2, 2.7)); ax.set_xlim(0, 15.6); ax.set_ylim(0, 4); ax.axis("off")
labels = [("0", "звільнений,\nстертий", "#ffffff", False),
          ("1", "хвіст\nσ=17, ls=40", "#d9d9d9", True), ("2", "σ=18, ls=42", "#d9d9d9", True),
          ("3", "σ=19, ls=43", "#ececec", True), ("4", "голова\nσ=20, ls=45", "#ececec", True),
          ("5", "вільний", "#ffffff", False),
          ("6", "σ=15:\nзастаріле BS\n(перерване\nстирання)", "#ffffff", True)]
for i, (nm, tx, fc, hasbs) in enumerate(labels):
    x = 0.3 + i * 1.75
    ax.add_patch(plt.Rectangle((x, 1.4), 1.6, 1.5, fc=fc, ec="#222222", lw=1.0, ls="--" if nm == "6" else "-"))
    if hasbs:
        ax.add_patch(plt.Rectangle((x, 2.6), 1.6, 0.3, fc="#bbbbbb" if nm != "6" else "#eeeeee", ec="#222222", lw=0.8))
        ax.text(x + 0.8, 2.75, "BS", fontsize=7, ha="center", va="center")
    ax.text(x + 0.8, 1.95, tx, fontsize=6.0, ha="center", va="center")
    ax.text(x + 0.8, 3.12, "блок " + nm, fontsize=8, ha="center")
for j, tx in enumerate(("ACK, ACK, …\n(активний)", "старші\nACK")):
    x = 12.75 + j * 1.45
    ax.add_patch(plt.Rectangle((x, 1.4), 1.35, 1.5, fc="#f7f7f7", ec="#222222", lw=1.0, hatch="//" if j == 0 else None))
    ax.text(x + 0.675, 1.95, tx, fontsize=6.0, ha="center", va="center", bbox=dict(fc="white", ec="none", pad=0.3))
    ax.text(x + 0.675, 3.12, f"блок {7 + j}", fontsize=8, ha="center")
ax.text(14.15, 3.55, "область підтверджень (k блоків)", fontsize=7.5, ha="center")
ax.plot([12.6, 12.6], [1.3, 3.4], color="#555555", lw=0.8, ls=":")
ax.annotate("", xy=(12.3, 1.2), xytext=(0.3, 1.2), arrowprops=dict(arrowstyle="-|>", lw=0.9))
ax.text(6.2, 0.95, "циклічний порядок відкриття блоків журналу, σ позначає порядковий номер відкриття, ls останній заголовок до відкриття", fontsize=7, ha="center")
ax.text(7.8, 0.35, "Журнал = ланцюг блоків 1–4 з послідовними σ, що закінчується головою. Хвіст стирається лише після ACK з W ≥ ls(блок 2) = 42",
        fontsize=6.8, ha="center")
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig2_log.png"), dpi=300, bbox_inches="tight", pad_inches=0.03); plt.close(fig)
print("ok")
