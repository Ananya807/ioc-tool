"""Draw docs/detections.png from an enriched CSV: python make_chart.py results/medusa_enriched.csv"""
import sys
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

src = sys.argv[1] if len(sys.argv) > 1 else "results/medusa_enriched.csv"
df = pd.read_csv(src)
ip = df[df.type == "ip"].sort_values(["vt_malicious", "abuse_score"]).reset_index(drop=True)
zero = int((ip.abuse_score == 0).sum())

fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 7.5), sharey=True, gridspec_kw={"wspace": 0.08})
y = list(range(len(ip)))
a1.barh(y, ip.vt_malicious, color="#c0392b")
a1.set_yticks(y)
a1.set_yticklabels(ip.value, fontsize=9)
a1.set_xlabel("VirusTotal engines flagging as malicious")
a1.set_title("VirusTotal detections", fontsize=11)
for i, v in enumerate(ip.vt_malicious):
    a1.text(v + 0.15, i, int(v), va="center", fontsize=8)
a2.barh(y, ip.abuse_score, color="#2c7fb8")
a2.set_xlim(0, 100)
a2.set_xlabel("AbuseIPDB confidence score (0-100)")
a2.set_title("AbuseIPDB score", fontsize=11)
for i, v in enumerate(ip.abuse_score):
    a2.text(v + 1, i, int(v), va="center", fontsize=8)
for a in (a1, a2):
    a.spines[["top", "right"]].set_visible(False)
fig.suptitle(f"{len(ip)} IPs, two sources, different answers", fontsize=13, y=0.97)
fig.text(0.5, 0.01, f"{zero} of {len(ip)} IPs have an AbuseIPDB score of 0, yet every IP has "
         f"{int(ip.vt_malicious.min())}+ VirusTotal detections.", ha="center", fontsize=9, color="#555")
plt.savefig("docs/detections.png", dpi=150, bbox_inches="tight")
print("wrote docs/detections.png")
