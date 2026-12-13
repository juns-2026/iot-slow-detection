"""Offline capacity pilot. Input events cover observed TCP prefixes only."""
from pathlib import Path
from heapq import heappop, heappush
import argparse
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

FEATURES = ("packet_count frame_bytes_total min_frame_bytes max_frame_bytes duration_ns "
            "iat_mean_us syn_count ack_count fin_count rst_count protocol_id").split()
PERIOD = 10_000_000_000
OUT = Path("results/experiment3/slot_pilot")


def event_stream(table):
    # No labels or end-of-flow statistics in admission decisions.
    counters = {}
    events = []
    for row in table.itertuples(index=False):
        epoch = row.first_ns // PERIOD
        previous, count = counters.get(row.src_ip, (epoch, 0))
        count = min(65535, (count >> min(epoch-previous, 16)) + 1)
        counters[row.src_ip] = (epoch, count)
        events.append((row.first_ns, row.decision_ns, count))
    return events


def allocate(events, threshold, slots):
    # 0 allocated, 1 below threshold, 2 pool full. A slot lasts until the decision.
    pool = []
    peak = 0
    status = np.zeros(len(events), dtype=np.uint8)
    for i, (start, deadline, count) in enumerate(events):
        while pool and pool[0] <= start:
            heappop(pool)
        if count < threshold:
            status[i] = 1
        elif slots and len(pool) >= slots:
            status[i] = 2
        else:
            heappush(pool, deadline)
            peak = max(peak, len(pool))
    return status, peak


def main(root):
    tables = []
    for label, stem in enumerate(["BenignTraffic", "DDoS-SlowLoris"]):
        table = pd.read_csv(root / "results/experiment3/paired" / f"{stem}_paired.csv")
        if not table.label.eq(label).all():
            raise ValueError("label mismatch")
        delay = table.decision_ns-table.first_ns
        if not delay.between(30_000_000_000,35_000_000_000,inclusive="left").all():
            raise ValueError("unexpected holding interval")
        tables.append(table)
    data = pd.concat(tables, ignore_index=True)
    fit = data[data.role=="fit"]
    model = DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=42)
    model.fit(fit[FEATURES], fit.label)
    rows = []
    for (role,label), table in data.groupby(["role","label"]):
        table = table.sort_values("first_ns",kind="stable")
        alarms = model.predict(table[FEATURES]).astype(bool)
        if role=="validation" and (len(table),int(alarms.sum())) != [(6440,36),(9916,9885)][label]:
            raise ValueError("baseline mismatch")
        events = event_stream(table)
        for threshold in [1,2,4,8,16]:
            for slots in [0,16,32,64,128,256,512,1024,2048,4096,8192]:
                status, peak = allocate(events,threshold,slots)
                admitted, below, full = np.bincount(status,minlength=3)
                kept, lost_gate, lost_full = np.bincount(status[alarms],minlength=3)
                if kept+lost_gate+lost_full != alarms.sum() or (slots and peak>slots):
                    raise ValueError("accounting mismatch")
                rows.append(dict(role=role,label=label,threshold=threshold,slots=slots,
                    peak=peak,n=len(table),admitted=admitted,below=below,full=full,
                    alerts=kept,lost_gate=lost_gate,lost_full=lost_full,
                    rate=kept/len(table),sources=table.src_ip.nunique()))
    OUT.mkdir(parents=True,exist_ok=True)
    result = pd.DataFrame(rows)
    result.to_csv(OUT/"sweep.csv",index=False)
    print(result.query("slots == 0").to_string(index=False))
    print(result.query("role=='validation' and label==1 and threshold==1").to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root",type=Path,default=Path("."))
    main(parser.parse_args().root)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    results = pd.read_csv(OUT/"sweep.csv")
    fig, axes = plt.subplots(1, 2, figsize=(11,4.4), layout="constrained")
    for role,color in [("fit","#135d80"),("validation","#b24b1a")]:
        subset = results.query("role == @role and label == 1 and threshold == 2 and slots > 0")
        for ax,values in zip(axes,[100*subset.rate,100*subset.full/subset.n]):
            ax.set_xscale("log",base=2)
            ax.plot(subset.slots,values,"o-",color=color,label=role)
            ax.set_xticks([16,64,256,1024,4096,8192],["16","64","256","1024","4096","8192"])
            ax.set_ylim(-3,103)
            ax.set_xlabel("Flow slots")
            ax.grid(axis="y",alpha=.25)
            ax.legend(frameon=False)
    axes[0].set_title("Candidate alarm rate (%)")
    axes[1].set_title("Rejected by full pool / all candidates (%)")
    fig.suptitle("SlowLoris observed TCP prefixes · admission threshold 2")
    fig.savefig(OUT/"capacity.pdf")
    plt.close(fig)
