"""Build an honest class-only ABI around the team's frozen emlearn headers."""
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parents[2]
out=root/'deploy/integration/models';out.mkdir(parents=True,exist_ok=True)
meta=json.loads((root/'c/meta.json').read_text())
assert meta['n_features']==7
heads=['flood','guess','stage']
hashes={h:hashlib.sha256((root/f'c/models/tree_{h}.h').read_bytes()).hexdigest() for h in heads}
header=(root/'deploy/runtime/models/model_bundle.h').read_text()
(out/'model_bundle.h').write_text(header)
source='/* Frozen main emlearn headers; '+json.dumps(hashes,sort_keys=True)+' */\n'
source+='#include "model_bundle.h"\n#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored "-Wunused-parameter"\n'
source+='\n'.join(f'#include "../../../c/models/tree_{h}.h"' for h in heads)+'\n'
source+='#pragma GCC diagnostic pop\n'
source+='const char *const nids_feature_names[NIDS_N_FEATURES] = {'+','.join(json.dumps(f) for f in meta['features'])+'};\n'
source+='const char *const nids_head_names[NIDS_N_HEADS] = {"flood","guess","stage"};\n'
for h in heads:source+=f'static const char *classes_{h}[]={{'+','.join(json.dumps(c) for c in meta['classes'][h])+'};\n'
source+='const char *nids_class_name(int h,int c) { switch(h) {\n'
for i,h in enumerate(heads):source+=f'case {i}: return c>=0 && c<{len(meta["classes"][h])} ? classes_{h}[c] : "Unknown";\n'
source+='default: return "Unknown"; }}\nint nids_predict_all(const float *x,size_t n,NidsPrediction p[NIDS_N_HEADS]) { if(n!=7) return -1;\n'
for i,h in enumerate(heads):source+=f'p[{i}].class_id=tree_{h}_predict(x,7); p[{i}].class_probability=-1; p[{i}].attack_probability=-1;\n'
source+='return 0; }\n'
(out/'model_bundle.c').write_text(source)
meta.update(probability_semantics='-1 means unavailable; frozen upstream class-only C headers',
            upstream_commit='7f7fbd9758e71f9dfffc33465e3bb353ddad3dc4',header_sha256=hashes)
(out/'meta.json').write_text(json.dumps(meta,indent=2)+'\n')
print('Team main class-only wrapper generated; experimental v3 preserved separately.')
