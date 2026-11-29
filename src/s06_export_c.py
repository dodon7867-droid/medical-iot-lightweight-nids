"""Stage 6: export the three final detector trees (k features chosen in stage 4, refit in stage 5) to C with emlearn and check them.

Writes c/models/tree_{flood,guess,stage}.h, c/models/nf.h (number of features), a test sample, and the sklearn
predictions for that sample.
Then `make -C c check` compiles each tree and reports: C vs sklearn agreement, ns per flow, code size.

dtype='float' matters: emlearn's default int16 conversion truncates thresholds such as
'Flow IAT Min' and disagrees with sklearn on part of the flows.

emlearn writes each split as `x < threshold`, but sklearn sends x <= threshold to the left.
About a third of our thresholds are whole numbers (counts such as w60_flows), so a value that
equals the threshold went the other way in C. We rewrite the comparison to `<=` after export.

Usage: python src/s06_export_c.py [--out outputs] [--cdir c]
"""
import argparse, json, os, pickle, re
import numpy as np
import emlearn

ap = argparse.ArgumentParser(); ap.add_argument('--out', default='outputs'); ap.add_argument('--cdir', default='c')
a = ap.parse_args()
K = json.load(open(os.path.join(a.out, 'final.json')))['k']
P = pickle.load(open(os.path.join(a.out, f'detectors_k{K}.pkl'), 'rb'))
X = np.load(os.path.join(a.out, f'test_sample_k{K}.npy')).astype(np.float32)
mdir = os.path.join(a.cdir, 'models'); os.makedirs(mdir, exist_ok=True)
for old in os.listdir(mdir):
    if old.endswith('.h'): os.remove(os.path.join(mdir, old))      # drop headers of an earlier k
open(os.path.join(mdir, 'nf.h'), 'w').write(f'#define NF {K}   /* number of features, order = meta.json "features" */\n')
X.tofile(os.path.join(a.cdir, 'X.bin'))
meta = {'n_rows': int(X.shape[0]), 'n_features': int(X.shape[1]), 'features': P['features'], 'classes': {}}
for t, m in P['models'].items():
    name = f'tree_{t}'
    hpath = os.path.join(mdir, name + '.h')
    emlearn.convert(m, method='inline', dtype='float').save(file=hpath, name=name)
    src = open(hpath).read()
    src, n_le = re.subn(r'(features\[\d+\]) < ', r'\1 <= ', src)   # match sklearn's x <= threshold
    open(hpath, 'w').write(src)
    cls = list(m.classes_); meta['classes'][t] = cls
    y = np.array([cls.index(v) for v in m.predict(X.astype(np.float64))], dtype=np.int32)
    y.tofile(os.path.join(a.cdir, f'y_{t}.bin'))
    print(f'[{t}] nodes={m.tree_.node_count} splits={n_le} classes={cls} -> {mdir}/{name}.h')
json.dump(meta, open(os.path.join(a.cdir, 'meta.json'), 'w'), indent=1)
