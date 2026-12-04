"""Portable C exporter preserving sklearn's soft-vote forests and float32 inputs.

Only the fitted DT, RF, ExtraTrees and explicit log+scale logistic pipelines
created by this study are accepted. Exported artifacts contain no training rows.
"""
import json
from pathlib import Path
import numpy as np
from sklearn.pipeline import Pipeline

HEADS = ('flood', 'guess', 'stage')


def number(value):
    value = float(value)
    if not np.isfinite(value):
        raise ValueError('Nonfinite model parameter')
    return value.hex()


def array(name, values, kind='double'):
    return f'static const {kind} {name}[] = {{' + ','.join(number(v) if kind == 'double' else str(int(v)) for v in values) + '};\n'


def export_bundle(models, head_features, global_features, destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    if len(set(global_features)) != len(global_features):
        raise ValueError('Duplicate features')
    maximum = max(len(models[head].classes_) for head in HEADS)
    header = f'''#ifndef MEDSEC_MODEL_BUNDLE_H
#define MEDSEC_MODEL_BUNDLE_H
#include <stddef.h>
#define NIDS_N_FEATURES {len(global_features)}
#define NIDS_N_HEADS 3
#define NIDS_MAX_CLASSES {maximum}
typedef struct {{ int class_id; double class_probability, attack_probability; }} NidsPrediction;
extern const char *const nids_feature_names[NIDS_N_FEATURES];
extern const char *const nids_head_names[NIDS_N_HEADS];
const char *nids_class_name(int head, int class_id);
int nids_predict_all(const float *x, size_t features, NidsPrediction out[NIDS_N_HEADS]);
#endif
'''
    source = '''/* Generated model parameters; do not edit by hand. */
#include "model_bundle.h"
#include <math.h>
#include <stdint.h>
typedef struct { int32_t left, right; int16_t feature; double threshold; } Split;
typedef struct { const Split *nodes; const double *leaves; int root; } Tree;
static inline void vote(const Tree *trees, int count, const float *x, int classes, double *scores) {
    for (int t=0; t<count; t++) {
        int node = trees[t].root;
        while (node >= 0) {
            const Split *split = &trees[t].nodes[node];
            node = (double)x[split->feature] <= split->threshold ? split->left : split->right;
        }
        const double *leaf = trees[t].leaves + (-node-1)*classes;
        for (int k=0; k<classes; k++) scores[k] += leaf[k];
    }
    for (int k=0; k<classes; k++) scores[k] /= count;
}
'''
    source += 'const char *const nids_feature_names[NIDS_N_FEATURES] = {' + ','.join(json.dumps(v) for v in global_features) + '};\n'
    source += 'const char *const nids_head_names[NIDS_N_HEADS] = {"flood","guess","stage"};\n'
    labels = {head: list(map(str, models[head].classes_)) for head in HEADS}
    for head in HEADS:
        source += f'static const char *const {head}_labels[] = {{' + ','.join(json.dumps(v) for v in labels[head]) + '};\n'
    counts = [len(labels[h]) for h in HEADS]
    source += array('class_counts', counts, 'int')
    source += 'const char *nids_class_name(int head, int id) {\n'
    source += 'if (head < 0 || head >= 3 || id < 0 || id >= class_counts[head]) return "Invalid";\n'
    source += 'switch(head) {case 0:return flood_labels[id];case 1:return guess_labels[id];default:return stage_labels[id];}}\n'
    for head in HEADS:
        model = models[head]
        mapping = [global_features.index(f) for f in head_features[head]]
        nclasses = len(labels[head])
        if isinstance(model, Pipeline):
            if list(model.named_steps) != ['log', 'scale', 'classifier']:
                raise ValueError('Unsupported logistic preprocessing')
            scale = model.named_steps['scale']
            lr = model.named_steps['classifier']
            source += array(f'{head}_features', mapping, 'int')
            source += array(f'{head}_mean', scale.mean_)
            source += array(f'{head}_scale', scale.scale_)
            source += array(f'{head}_coef', lr.coef_.ravel())
            source += array(f'{head}_intercept', lr.intercept_)
            rows = lr.coef_.shape[0]
            source += f'''static void {head}_probabilities(const float *x, double *scores) {{
double z[{len(mapping)}];
for (int j=0;j<{len(mapping)};j++) {{
 double v=(double)x[{head}_features[j]];
 double logged=copysign(log1p(fabs(v)),v);
 z[j]=(logged-{head}_mean[j])/{head}_scale[j];
}}
double logits[{nclasses}]={{0}};
for (int k=0;k<{rows};k++) {{
 double v={head}_intercept[k];
 for(int j=0;j<{len(mapping)};j++) v += {head}_coef[k*{len(mapping)}+j]*z[j];
 logits[{('k+1' if rows == 1 else 'k')}]=v;
}}
double maximum=logits[0],total=0;
for(int k=1;k<{nclasses};k++) if(logits[k]>maximum) maximum=logits[k];
for(int k=0;k<{nclasses};k++) {{scores[k]=exp(logits[k]-maximum);total+=scores[k];}}
for(int k=0;k<{nclasses};k++) scores[k]/=total;
}}
'''
        else:
            trees = getattr(model, 'estimators_', [model])
            tree_records = []
            for index, fitted in enumerate(trees):
                tree = fitted.tree_
                internal = np.flatnonzero(tree.children_left != -1)
                leaves = np.flatnonzero(tree.children_left == -1)
                indices = {int(node): i for i, node in enumerate(internal)}
                indices.update({int(node): -i-1 for i, node in enumerate(leaves)})
                prefix = f'{head}_{index}'
                splits = []
                for node in internal:
                    feature = mapping[int(tree.feature[node])]
                    splits.append('{' + f'{indices[int(tree.children_left[node])]},'
                                  f'{indices[int(tree.children_right[node])]},'
                                  f'{feature},{number(tree.threshold[node])}' + '}')
                source += f'static const Split {prefix}_nodes[] = {{' + ','.join(splits or ['{0,0,0,0}']) + '};\n'
                values = np.asarray(tree.value[leaves, 0, :], dtype=np.float64)
                if values.shape[1] != nclasses or not np.allclose(values.sum(axis=1), 1.0, atol=1e-10):
                    raise ValueError('Expected sklearn 1.7 normalized leaf probabilities')
                source += array(f'{prefix}_leaves', values.ravel())
                tree_records.append('{' + f'{prefix}_nodes,{prefix}_leaves,{indices[0]}' + '}')
            source += f'static const Tree {head}_trees[] = {{' + ','.join(tree_records) + '};\n'
            source += f'static void {head}_probabilities(const float *x,double *scores) {{vote({head}_trees,{len(trees)},x,{nclasses},scores);}}\n'
    source += '''int nids_predict_all(const float *x,size_t features,NidsPrediction out[NIDS_N_HEADS]) {
if(!x || !out || features!=NIDS_N_FEATURES) return -1;
double scores[NIDS_N_HEADS][NIDS_MAX_CLASSES]={{0}};
flood_probabilities(x,scores[0]);guess_probabilities(x,scores[1]);stage_probabilities(x,scores[2]);
'''
    for i, head in enumerate(HEADS):
        benign = labels[head].index('Benign')
        source += f'''int best_{i}=0;
for(int j=1;j<{len(labels[head])};j++) if(scores[{i}][j]>scores[{i}][best_{i}]) best_{i}=j;
out[{i}].class_id=best_{i};out[{i}].class_probability=scores[{i}][best_{i}];
out[{i}].attack_probability=1.0-scores[{i}][{benign}];
'''
    source += 'return 0;}\n'
    (destination / 'model_bundle.h').write_text(header)
    (destination / 'model_bundle.c').write_text(source)
    metadata = {'n_features': len(global_features), 'features': global_features, 'classes': labels,
                'head_features': head_features, 'input_dtype': 'float32',
                'comparison': '<= against exact double thresholds', 'forest_vote': 'mean leaf probabilities'}
    (destination / 'meta.json').write_text(json.dumps(metadata, indent=2) + '\n')
    return metadata
