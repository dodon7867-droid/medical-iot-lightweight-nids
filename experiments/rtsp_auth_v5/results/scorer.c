#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "model.h"
static int valid(const double x[9]){
 const int ix[]={0,1,2,4,5,8};
 for(int i=0;i<9;i++)if(!isfinite(x[i])||x[i]<0)return 0;
 for(int i=0;i<6;i++)if(fabs(x[ix[i]]-round(x[ix[i]]))>1e-9)return 0;
 if(x[3]>1||x[4]>x[0]||x[8]>x[1]||(x[0]==0&&x[8]!=0))return 0;
 double d=x[0]+x[1];if(d<1)d=1;
 if(fabs(x[3]-x[0]/d)>1e-7||x[7]>x[6]+1e-7||(x[0]<2&&x[7]!=0))return 0;
 return 1;
}
static int num(char *p,char **end,double *v){errno=0;*v=strtod(p,end);return *end!=p&&errno!=ERANGE&&isfinite(*v);}
static int emit(const double x[9]){
 if(!valid(x))return 0;
 double p=auth_score(x);if(!isfinite(p))return 0;
 printf("{\"model_id\":\"%s\",\"score\":%.17g,\"threshold\":%.17g,\"prediction\":\"%s\",\"features\":{",AUTH_MODEL_ID,p,auth_threshold,auth_prediction(p));
 for(int i=0;i<9;i++)printf("%s\"%s\":%.17g",i?",":"",auth_names[i],x[i]);
 puts("}}");fflush(stdout);return 1;
}
int main(int argc,char **argv){
 double x[9];
 if(argc==10){
  for(int i=0;i<9;i++){char *end;if(!num(argv[i+1],&end,&x[i])||*end)goto invalid;}
  if(!emit(x))goto invalid;
  return 0;
 }
 if(argc!=1)goto invalid;
 char line[4096];
 while(fgets(line,sizeof(line),stdin)){
  if(!strchr(line,'\n')&&!feof(stdin))goto invalid;
  char *p=line;while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n')p++;
  if(!*p)continue;
  for(int i=0;i<9;i++){char *end;if(!num(p,&end,&x[i]))goto invalid;p=end;}
  while(*p==' '||*p=='\t'||*p=='\r'||*p=='\n')p++;
  if(*p||!emit(x))goto invalid;
 }
 return ferror(stdin)?3:0;
invalid:
 fputs("{\"error\":\"exactly nine finite consistent nonnegative features required\"}\n",stderr);return 2;
}
