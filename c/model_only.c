/* Compiled alone to measure the code size of one tree:
   cc -Os -c -DDET=stage -include models/nf.h -include models/tree_stage.h model_only.c */
#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
int predict_one(const float *f) { return CAT(CAT(tree_, DET), _predict)(f, NF); }
