"""Render the capacity sweep and compare equal logical storage budgets."""
import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
import pandas as pd
from replay_slots import OUT

data = pd.read_csv(OUT/"sweep.csv")
pool = data[(data.source_slots==256)&(data.gate==2)&(data.capacity>0)].copy()
base = data[(data.gate==1)&(data.capacity>0)].copy()
# Assumed aligned payload only, excluding indexing and allocator overhead.
for table in [pool,base]:
    table["bytes"] = 48*table.capacity+12*table.source_slots
same = pool.merge(base,on=["pcap","role","bytes"],suffixes=("_gate","_all"))
same.to_csv(OUT/"equal_memory.csv",index=False)
fig,axes=plt.subplots(1,2,figsize=(11,4.5),layout="constrained")
for role,color,title in [("fit","#B54E24","Fit period"),("validation","#006F76","Validation period")]:
    attack=pool[(pool.role==role)&pool.pcap.str.startswith("DDoS")].sort_values("capacity")
    axes[0].plot(attack.capacity,attack.rate*100,".-",color=color,label=title)
    axes[1].plot(attack.capacity,100*attack.lost_full/attack.n,".-",color=color,label=title)
for ax,title in zip(axes,["Candidate alarm rate (%)","Alarms lost to saturation / candidates (%)"]):
    ax.set_xscale("log",base=2)
    ax.set_xticks([32,128,512,1024,2048,4096],["32","128","512","1024","2048","4096"])
    ax.set_xlabel("Detailed flow slots")
    ax.set_title(title,fontsize=12)
    ax.set_ylim(-3,103)
    ax.grid(axis="y",alpha=.25)
    ax.legend(frameon=False)
fig.suptitle("SlowLoris · TCP event replay · 256 source entries · threshold 2")
fig.savefig(OUT/"capacity.pdf")
plt.close(fig)

fig,axes=plt.subplots(1,2,figsize=(10,4.3),layout="constrained")
for ax,(pcap,group) in zip(axes,same[same.role=="validation"].groupby("pcap")):
    group=group.sort_values("bytes")
    for method,color,title in [("all","#485A8B","All requests"),("gate","#007F75","Threshold 2")]:
        ax.plot(group.bytes/1024,100*group["rate_"+method],"o-",color=color,label=title)
    ax.set_xlabel("Logical record budget (KiB)")
    ax.set_title("Normal false alarm rate (%)" if pcap.startswith("Benign") else "SlowLoris candidate alarm rate (%)")
    ax.grid(axis="y",alpha=.25)
    ax.legend(frameon=False)
fig.suptitle("Equal logical storage · internal validation · 48 B per flow, 12 B per source")
fig.savefig(OUT/"equal_budget.pdf")
