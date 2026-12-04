#ifndef MEDSEC_MODEL_BUNDLE_H
#define MEDSEC_MODEL_BUNDLE_H
#include <stddef.h>
#define NIDS_N_FEATURES 7
#define NIDS_N_HEADS 3
#define NIDS_MAX_CLASSES 5
typedef struct { int class_id; double class_probability, attack_probability; } NidsPrediction;
extern const char *const nids_feature_names[NIDS_N_FEATURES];
extern const char *const nids_head_names[NIDS_N_HEADS];
const char *nids_class_name(int head, int class_id);
int nids_predict_all(const float *x, size_t features, NidsPrediction out[NIDS_N_HEADS]);
#endif
