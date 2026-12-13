"""Planter Type_1 table generation for the frozen bin tree."""
import ast, hashlib, itertools, math, os, re, struct, sys, tempfile, json
from pathlib import Path
import numpy as np
import pandas as pd
from prepare_planter_v1 import prepare, encode, DATA, FEATURES

def generate(src, model, maxima):
    raw=src.read_bytes()
    if hashlib.sha256(raw).hexdigest()!='097f3c0a066fb9566d1e270b2c1886e3d8da04527b5ec351d00b1890d2d48b28':
        raise ValueError('Unexpected Planter Type_1 source')
    # Select original functions only; avoid training, config writes and optional imports.
    names=set('get_lineage find_feature_split generate_feature_tables find_classification find_path_for_leaf_nodes generate_code_table_for_path generate_code_table generate_table'.split())
    tree=ast.parse(raw)
    tree.body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    assert {n.name for n in tree.body}==names
    ns=dict(np=np,math=math,re=re)
    exec(compile(tree,str(src),'exec'),ns)
    cwd=Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            Path('src/temp').mkdir(parents=True)
            result=ns['generate_table'](model,0,len(maxima),{},maxima)[0]
        finally:
            os.chdir(cwd)
    return result

def main():
    if not __debug__: raise ValueError('Assertions required')
    out=DATA/'bmv2'/'planter_v1'
    out.mkdir(parents=True,exist_ok=True)
    repo=Path(sys.argv[1] if len(sys.argv)>1 else '../Planter')
    frame,original,model,spec=prepare()
    assert spec==json.loads(Path('records/planter_edges_reference_v1.json').read_text())
    maxima=[len(spec[k]) for k in FEATURES]
    active=[i for i,v in enumerate(maxima) if v]
    tab=generate(repo/'src/models/DT/Type_1/table_generator.py',model,maxima)
    print()
    for i,v in enumerate(maxima):
        assert tab[f'feature {i}']=={j:j for j in range(v+1)}
    lookup={}
    for entry in tab['code to vote'].values():
        key=tuple(int(entry[f'f{i} code']) for i in active)
        assert key not in lookup
        lookup[key]=int(entry['leaf'])
    grid=pd.DataFrame(itertools.product(*(range(v+1) for v in maxima)),columns=FEATURES)
    assert len(lookup)==len(grid)==6048 and len(active)==7
    print('Planter exact keys:',len(lookup),[FEATURES[i] for i in active])
    fmt=struct.Struct('!I8B')
    test=pd.read_csv(DATA/'slot_test_v1/predictions.csv.gz')
    counts=[]
    with (out/'case0.bin').open('wb') as f:
        seq=0
        for label,x in [('grid',grid),('fit',frame[frame.role=='fit']),('validation',frame[frame.role=='validation']),('test',test)]:
            z=x if label=='grid' else encode(x,spec)
            y=model.predict(z) if label=='grid' else original.predict(x[FEATURES])
            if label=='test': assert np.array_equal(y,x.unlimited)
            keys=list(z.iloc[:,active].itertuples(index=False,name=None))
            assert np.array_equal([lookup[k] for k in keys],y)
            if label in ['grid','test']:
                for key,expected in zip(keys,y):
                    seq+=1
                    f.write(fmt.pack(seq,*key,int(expected)))
            print(label,len(y),'matched',flush=True)
            counts.append((label,len(y),int(y.sum())))
    assert seq==33781
    pd.DataFrame(counts,columns=['group','n','positive']).to_csv(out/'checks.csv',index=False)
    with (out/'entries.txt').open('w') as f:
        for key,v in sorted(lookup.items()):
            print('table_add Classify.dt Classify.vote',*key,'=>',v,file=f)
    (out/'encoding.json').write_text(json.dumps({FEATURES[i]:spec[FEATURES[i]] for i in active},indent=2))
if __name__=='__main__': main()
