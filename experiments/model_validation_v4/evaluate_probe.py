"""Read-only C inference comparison on a separately supplied private 7-feature probe.

Example input: {"features":[...seven exact names...],"vectors":[[...]],
"context":"known normal stream","source_run":"new-run-id"}. Never refits or deploys.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import numpy as np

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo',type=Path,required=True);parser.add_argument('--private',type=Path,required=True)
parser.add_argument('--input',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args();expected=json.loads((args.repo/'deploy/integration/models/meta.json').read_text())['features']
probe=json.loads(args.input.read_text());assert probe['features']==expected
X=np.ascontiguousarray(probe['vectors'],dtype=np.float32);assert X.ndim==2 and X.shape[1]==7 and np.isfinite(X).all()
class Prediction(ctypes.Structure):_fields_=[('class_id',ctypes.c_int),('class_probability',ctypes.c_double),('attack_probability',ctypes.c_double)]
report={'input_sha256':hashlib.sha256(args.input.read_bytes()).hexdigest(),'rows':len(X),'context':probe.get('context'),
        'source_run':probe.get('source_run'),'role':'new operational diagnostic only; no accuracy claim without independent labels','models':{}}
with tempfile.TemporaryDirectory(prefix='probe-',dir=args.private) as work:
    for name,directory in [('frozen_main_K100',args.repo/'deploy/integration/models'),('experimental_v3',args.repo/'deploy/runtime/models'),('adapted_v4',args.private/'adapted_c')]:
        output=Path(work)/(name+'.so');subprocess.run(['gcc','-O2','-shared','-fPIC',str(directory/'model_bundle.c'),'-lm','-o',str(output)],check=True)
        lib=ctypes.CDLL(str(output));lib.nids_predict_all.argtypes=[ctypes.POINTER(ctypes.c_float),ctypes.c_size_t,ctypes.POINTER(Prediction)]
        lib.nids_class_name.argtypes=[ctypes.c_int,ctypes.c_int];lib.nids_class_name.restype=ctypes.c_char_p
        labels=[]
        for row in X:
            predictions=(Prediction*3)();assert lib.nids_predict_all(row.ctypes.data_as(ctypes.POINTER(ctypes.c_float)),7,predictions)==0
            labels.append([lib.nids_class_name(h,predictions[h].class_id).decode() for h in range(3)])
        report['models'][name]={'labels':labels,'raw_flag_rows':sum(any(v!='Benign' for v in row) for row in labels),
                              'bundle_sha256':hashlib.sha256((directory/'model_bundle.c').read_bytes()).hexdigest()}
args.output.write_text(json.dumps(report,indent=2)+'\n');args.output.chmod(0o600)
print(json.dumps({name:value['raw_flag_rows'] for name,value in report['models'].items()}))
