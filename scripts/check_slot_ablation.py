from replay_slots import DATA, FEATURES, OUT
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

parts=[]
for stem in ["BenignTraffic","DDoS-SlowLoris"]:
    table=pd.read_csv(DATA/"paired"/(stem+"_paired.csv"))
    for role in ["fit","validation"]:
        parts.append(table[table.role==role])
background=pd.read_csv(DATA/"background_v1/background_predictions.csv")
background["role"]="background"
background["label"]=-1
parts.append(background)
data=pd.concat(parts,ignore_index=True)
folder=DATA/"ablation_v1"
counts=pd.read_csv(folder/"components.csv.gz")
assert data[["role","label","decision_ns"]].equals(counts[["role","label","decision_ns"]])
assert (counts.own+counts.others==data.source_long_sparse_count).all()
data[["own","others"]]=counts[["own","others"]]
train=data[data.role=="fit"]
test=data[data.role!="fit"].reset_index(drop=True)
previous=pd.read_csv(folder/"predictions.csv.gz")
for col in ["src_ip","src_port","dst_ip","dst_port","decision_ns","own","others"]:
    assert test[col].equals(previous[col])
for name,extra in zip("ABCD",[[],["own"],["others"],["source_long_sparse_count"]]):
    cols=FEATURES+extra
    tree=DecisionTreeClassifier(max_depth=5,class_weight="balanced",random_state=42)
    tree.fit(train[cols],train.label)
    test[name]=tree.predict(test[cols])
    assert np.array_equal(test[name],previous[name])
assert test.C.eq(test.D).all()
OUT.mkdir(exist_ok=True)
print(test.groupby("label")[list("ABCD")].sum())
test.groupby("label")[list("ABCD")].sum().to_csv(OUT/"ablation_check.csv")
