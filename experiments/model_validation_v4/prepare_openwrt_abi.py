from pathlib import Path
import json
import sys
import hashlib
import joblib
import numpy as np
R=Path('/home/medsec/medical-iot-lightweight-nids-physical-camera');P=Path.home()/'nids-lab/model-study/validation-v4';O=P/'vm_abi';O.mkdir(mode=0o700,exist_ok=True)
sys.path.insert(0,str(R/'experiments/model_selection'))
from finalize import matrix
D=joblib.load(Path.home()/'nids-lab/model-study/run-v1/prepared.joblib');bundle=joblib.load(P/'adapted_models.joblib');features=bundle['features']
indices=np.flatnonzero(D['va']);y=D['ys'];rng=np.random.default_rng(20261204)
mandatory=np.concatenate([rng.choice(indices[y[indices]==label],min(10,int((y[indices]==label).sum())),replace=False) for label in sorted(set(y[indices]))])
selected=np.concatenate([mandatory,rng.choice(np.setdiff1d(indices,mandatory),1000-len(mandatory),replace=False)])
X=matrix(D['D'].iloc[selected],features);X.tofile(O/'input.bin')
meta=json.loads((P/'adapted_c/meta.json').read_text());pred=[]
for head in ['flood','guess','stage']:
    classes=meta['classes'][head];pred.append([classes.index(label) for label in bundle['models'][head].predict(X)])
expected=np.array(pred).T;np.savetxt(O/'expected.csv',expected,fmt='%d',delimiter=',',header='flood,guess,stage',comments='')
plan={'purpose':'additional trained candidate OpenWrt ABI parity only; not deployment promotion or independent accuracy',
      'rows':1000,'features':7,'heads':3,'expected_predictions':3000,'source_bundle_sha256':hashlib.sha256((P/'adapted_c/model_bundle.c').read_bytes()).hexdigest(),
      'sample':'same fixed-seed stratified reused validation ABI sample; no public test/RunB access','deployment_qualified':False}
(O/'plan.json').write_text(json.dumps(plan,indent=2)+'\n');print('Locked ABI plan: 1000 validation rows, 3000 native comparisons')
