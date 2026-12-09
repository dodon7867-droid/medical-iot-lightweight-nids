#!/usr/bin/env python3
import ctypes
from pathlib import Path
import subprocess
import tempfile
import unittest
import numpy as np
import pandas as pd
from sklearn.datasets import make_classification
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
from export_c import export_bundle, HEADS
from finalize import matrix


def signed_log(X):
    X = np.asarray(X, dtype=np.float64)
    return np.sign(X)*np.log1p(np.abs(X))


class Prediction(ctypes.Structure):
    _fields_ = [('class_id', ctypes.c_int), ('class_probability', ctypes.c_double), ('attack_probability', ctypes.c_double)]


class ExportTests(unittest.TestCase):
    def test_dataframe_input_is_row_contiguous_for_native_pointer(self):
        original = np.arange(72,dtype=np.float64).reshape(12,6,order='F')
        frame = pd.DataFrame(original,columns=[f'f{i}' for i in range(6)])
        converted = matrix(frame,list(frame.columns))
        self.assertTrue(converted.flags.c_contiguous)
        self.assertEqual(converted.dtype,np.float32)
        np.testing.assert_array_equal(converted,original.astype(np.float32))

    def check_models(self, logistic=False):
        X, encoded = make_classification(n_samples=800, n_features=6, n_informative=4, n_redundant=0,
                                          n_classes=3, n_clusters_per_class=1, random_state=41)
        X = X.astype(np.float32)
        y = np.array(['Attack1', 'Attack2', 'Benign'])[encoded]
        factories = [DecisionTreeClassifier(max_depth=5,min_samples_leaf=9,random_state=1),
                     RandomForestClassifier(n_estimators=7,max_depth=5,min_samples_leaf=7,random_state=2,n_jobs=1),
                     ExtraTreesClassifier(n_estimators=9,max_depth=5,min_samples_leaf=7,random_state=3,n_jobs=1)]
        if logistic:
            factories[0] = Pipeline([('log',FunctionTransformer(signed_log)),('scale',StandardScaler()),
                                     ('classifier',LogisticRegression(max_iter=400))])
        features = [f'f{i}' for i in range(6)]
        # Reversed per-head inputs exercise schema remapping, not only tree traversal.
        mappings = {head: features[::-1] if i == 1 else features for i,head in enumerate(HEADS)}
        models = {head: factories[i].fit(X[:600, ::-1] if i == 1 else X[:600],y[:600]) for i,head in enumerate(HEADS)}
        vectors = [*X[600:]]
        for head, model in models.items():
            if hasattr(model,'tree_'):
                for feature, threshold in zip(model.tree_.feature,model.tree_.threshold):
                    if feature < 0: continue
                    for direction in (-np.inf,np.inf):
                        v=np.zeros(6,dtype=np.float32)
                        v[feature]=np.nextafter(np.float32(threshold),np.float32(direction))
                        vectors.append(v)
        vectors=np.asarray(vectors,dtype=np.float32)
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder)
            export_bundle(models,mappings,features,folder)
            subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(folder/'model_bundle.c'),'-lm','-o',str(folder/'model.so')],check=True)
            library=ctypes.CDLL(str(folder/'model.so'))
            library.nids_predict_all.argtypes=[ctypes.POINTER(ctypes.c_float),ctypes.c_size_t,ctypes.POINTER(Prediction)]
            library.nids_predict_all.restype=ctypes.c_int
            expected={head: model.predict(vectors[:,::-1] if i==1 else vectors) for i,(head,model) in enumerate(models.items())}
            proba={head: model.predict_proba(vectors[:,::-1] if i==1 else vectors) for i,(head,model) in enumerate(models.items())}
            for index,vector in enumerate(vectors):
                output=(Prediction*3)()
                self.assertEqual(library.nids_predict_all(vector.ctypes.data_as(ctypes.POINTER(ctypes.c_float)),6,output),0)
                for i,head in enumerate(HEADS):
                    self.assertEqual(models[head].classes_[output[i].class_id],expected[head][index])
                    self.assertAlmostEqual(output[i].class_probability,float(proba[head][index].max()),places=10)
                    benign=list(models[head].classes_).index('Benign')
                    self.assertAlmostEqual(output[i].attack_probability,1-float(proba[head][index,benign]),places=10)
            self.assertEqual(library.nids_predict_all(vectors[0].ctypes.data_as(ctypes.POINTER(ctypes.c_float)),5,(Prediction*3)()),-1)

    def test_tree_forest_probabilities_and_threshold_boundaries(self):
        self.check_models()

    def test_log_scaled_logistic_export(self):
        self.check_models(logistic=True)


if __name__=='__main__':
    unittest.main()
