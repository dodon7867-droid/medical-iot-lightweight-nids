/* Frozen main emlearn headers; {"flood": "673aa2e1d827a5596052d1567e4569ef30d0ec4181170c01f7313bae034926dd", "guess": "ea36d481f821797a1d2801ee1923b5a87987ae6ec559f0b1ad005a032b9a93b7", "stage": "dd2cf6a983e2099f4aa53586d2f425aedaf0d89b2b03adca2b8326d9120dbbde"} */
#include "model_bundle.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "../../../c/models/tree_flood.h"
#include "../../../c/models/tree_guess.h"
#include "../../../c/models/tree_stage.h"
#pragma GCC diagnostic pop
const char *const nids_feature_names[NIDS_N_FEATURES] = {"Flow Pkts/s","Flow IAT Min","Fwd IAT Min","Pkt Len Max","SYN Flag Cnt","w60_flows","w60_dports"};
const char *const nids_head_names[NIDS_N_HEADS] = {"flood","guess","stage"};
static const char *classes_flood[]={"Benign","MQTT attack"};
static const char *classes_guess[]={"Benign","Server SSH guess"};
static const char *classes_stage[]={"Benign","Device PW guess","Exfiltration","Lateral movement","Reconnaissance"};
const char *nids_class_name(int h,int c) { switch(h) {
case 0: return c>=0 && c<2 ? classes_flood[c] : "Unknown";
case 1: return c>=0 && c<2 ? classes_guess[c] : "Unknown";
case 2: return c>=0 && c<5 ? classes_stage[c] : "Unknown";
default: return "Unknown"; }}
int nids_predict_all(const float *x,size_t n,NidsPrediction p[NIDS_N_HEADS]) { if(n!=7) return -1;
p[0].class_id=tree_flood_predict(x,7); p[0].class_probability=-1; p[0].attack_probability=-1;
p[1].class_id=tree_guess_predict(x,7); p[1].class_probability=-1; p[1].attack_probability=-1;
p[2].class_id=tree_stage_predict(x,7); p[2].class_probability=-1; p[2].attack_probability=-1;
return 0; }
