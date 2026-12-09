#ifndef RTSP_AUTH_V5_MODEL_H
#define RTSP_AUTH_V5_MODEL_H
#include <math.h>
#define AUTH_MODEL_ID "db163d891618c0c55e3c45ab36bf3eda0178b60aeddb7318184ee576e2c69a97"
static const double auth_threshold=0.90000000000000002;
static const char *const auth_names[9]={"failure_count","success_count","challenge_count","failure_ratio","max_failure_streak","distinct_users","duration_s","mean_failure_gap_s","successes_after_failure"};
static const double auth_mean[9]={2.7916666666666665,0.625,3.6666666666666665,0.63392857142857151,2.7916666666666665,1.1666666666666667,1.375416666666667,0.34663055555557148,0.25};
static const double auth_scale[9]={2.2909089656485451,0.85695682505013049,1.7716909687891083,0.43058184214980044,2.2909089656485451,0.89752746785575077,1.57575714384828,0.53909613783224175,0.4330127018922193};
static const double auth_coef[9]={0.81000625877846366,-0.47100011087138161,0.69929701287470902,0.53456725909989866,0.81000625877846366,0.37650216142013243,0.38118046003865763,0.28988538177833173,-0.69678386192439168};
static double auth_score(const double x[9]){double z=-0.17930356464486097;
for(int i=0;i<9;i++) z+=((x[i]-auth_mean[i])/auth_scale[i])*auth_coef[i];
if(z>=0) return 1.0/(1.0+exp(-z));
double e=exp(z);return e/(1.0+e);}
static const char *auth_prediction(double p){if(p>=auth_threshold)return "guessing_pattern";if(p<=1.0-auth_threshold)return "typical";return "uncertain";}
#endif
