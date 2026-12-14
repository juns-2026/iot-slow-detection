"""Read-only audit of the archived V18 results. Python standard library only."""
import csv
import hashlib
import math
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "results/paper_v18"
EXP = ROOT / "results/experiment3"
RUN = EXP / "tofino/tna_v18_DaQayr"


def read(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def check(condition, message):
    if not condition:
        raise SystemExit("FAIL " + message)


def close(a, b, message):
    check(math.isclose(float(a), float(b), abs_tol=1e-9), message)


def main():
    for line in (PAPER / "sha256.txt").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        check(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name)
    for name in ("rates.csv", "per_seed.csv"):
        check(read(EXP / "budget_v18" / name) == read(RUN / name), name)
    rows = read(RUN / "per_seed.csv")
    check(len(rows) == 396, "seed row count")
    rates = {}
    for row in read(RUN / "rates.csv"):
        key = ("module", "policy", "group")
        trials = [x for x in rows if all(x[k] == row[k] for k in key)
                  and int(x["seed"]) >= 0]
        check(sorted(int(x["seed"]) for x in trials) == list(range(10)), str(row))
        values = [100 * int(x["alerts"]) / int(x["n"]) for x in trials]
        for field, fn in (("mean_pct", mean), ("min_pct", min), ("max_pct", max)):
            close(row[field], fn(values), str(row))
        rates[tuple(row[k] for k in key)] = mean(values)
    check(len(rates) == 36, "rate groups")
    coverage = {x["group"]: int(x["common"]) for x in read(PAPER / "coverage.csv")}
    check(coverage == dict(normal=3438, background=779, candidate=23516), "coverage")
    table = {(x["group"], x["model"]): x for x in read(PAPER / "three_way.csv")}
    scope = {(x["group"], x["model"]): x for x in read(PAPER / "scope/scope.csv")
             if x["scope"] == "common"}
    for group, n in coverage.items():
        for model in ("A", "B", "V18"):
            x, y = table[group, model], scope[group, model]
            check(int(x["n"]) == int(y["observed"]) == n, group)
            close(x["mean_alerts"], y["alarms"], group)
            close(x["pct"], 100 * float(y["alarms"]) / n, group)
        close(table[group, "V18"]["pct"], rates["p4", "both", group], group)
    for name in ("A_matrix.csv", "history_matrix.csv"):
        matrix = read(PAPER / name)
        labels = list(matrix[0])[1:]
        check(len(labels) == 6 and labels == [r["true_label"] for r in matrix], name)
        check(sum(int(r[k]) for r in matrix for k in labels) == 477927, name)
    allowed = set()
    for row in read(RUN / "summary.csv"):
        check(row["status"] == "PASS" and int(row["rc"]) == 0, row["module"])
        if all(int(row[k + "_units"]) <= cap for k, cap in
               zip(("SRAM", "TCAM", "MapRAM"), (54, 8, 26))):
            allowed.add(row["module"])
    check(allowed == {"n4", "n8", "p4"}, "budget")
    print("PASS V18 | 396 replay rows | 9 shared rates | 2 matrices | budget n4 n8 p4")


if __name__ == "__main__":
    main()
