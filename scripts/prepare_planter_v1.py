"""Encode the frozen tree by ordered threshold bins, prior to Planter mapping."""
from copy import deepcopy
from pathlib import Path
import json, numpy as np, pandas as pd
from replay_slots import DATA,FEATURES,DecisionTreeClassifier

def encode(x,spec):
    z={}
    for key,edges in spec.items():
        values=x[key].to_numpy(dtype=np.float32).astype('float64')
        if not np.isfinite(values).all(): raise ValueError(key)
        z[key]=np.searchsorted(np.asarray(edges,dtype='float64'),values,side='left')
    return pd.DataFrame(z)

def prepare():
    frame=pd.concat([pd.read_csv(DATA/'paired'/f'{n}_paired.csv') for n in ('BenignTraffic','DDoS-SlowLoris')],ignore_index=True)
    fit=frame[frame.role=='fit']
    assert len(fit)==88666
    tree=DecisionTreeClassifier(max_depth=5,class_weight='balanced',random_state=42).fit(fit[FEATURES],fit.label)
    mapped=deepcopy(tree)
    orig=tree.tree_
    spec={k:sorted(set(orig.threshold[orig.feature==j].tolist())) for j,k in enumerate(FEATURES)}
    for i,j in enumerate(orig.feature):
        if j>=0:
            mapped.tree_.threshold[i]=spec[FEATURES[j]].index(orig.threshold[i])+0.5
    return frame,tree,mapped,spec

if __name__=='__main__':
    if not __debug__: raise RuntimeError('Assertions required')
    frame,tree,mapped,spec=prepare()
    out=DATA/'bmv2'/'planter_prepare_v1'
    out.mkdir(parents=True,exist_ok=True)
    test=pd.read_csv(DATA/'slot_test_v1'/'predictions.csv.gz')
    assert len(test)==27733
    assert np.array_equal(tree.predict(test[FEATURES]),test.unlimited)
    rows=[]
    for role,x in [('fit',frame[frame.role=='fit']),('validation',frame[frame.role=='validation']),('test',test)]:
        a=x[FEATURES]
        z=encode(a,spec)
        assert np.array_equal(tree.apply(a),mapped.apply(z))
        assert np.array_equal(tree.predict(a),mapped.predict(z))
        print(role,len(x),'叶节点和预测逐条一致')
        rows.append([role,len(x),int(mapped.predict(z).sum())])
    nodes=[]
    for i,j in enumerate(tree.tree_.feature):
        nodes.append(dict(node=i,feature=FEATURES[j] if j>=0 else 'leaf',
            original_threshold=tree.tree_.threshold[i] if j>=0 else None,
            bin_threshold=mapped.tree_.threshold[i] if j>=0 else None,
            left=tree.tree_.children_left[i],right=tree.tree_.children_right[i],
            prediction=int(tree.classes_[tree.tree_.value[i].argmax()])))
    pd.DataFrame(nodes).to_csv(out/'nodes.csv',index=False)
    pd.DataFrame(rows,columns=['split','n','positive']).to_csv(out/'check.csv',index=False)
    (out/'edges.json').write_text(json.dumps(spec,indent=2)+'\n')
    print('nodes',len(nodes),'leaves',tree.get_n_leaves())
    print('bins', {k:len(v)+1 for k,v in spec.items() if v})
