#!/usr/bin/env python3
"""Frozen episode-model selection and pure-C export. No fitting without real data."""
import argparse,hashlib,json,math,os,platform,subprocess,sys,time,warnings
from pathlib import Path
FEATURES=["failure_count","success_count","challenge_count","failure_ratio","max_failure_streak","distinct_users","duration_s","mean_failure_gap_s","successes_after_failure"]
LABELS={"normal":0,"controlled_guess":1}
PARAMS={"C":1.0,"class_weight":"balanced","random_state":17,"solver":"lbfgs","max_iter":2000,"tol":1e-8}
COUNTS={"train":(24,12,12),"validation":(8,4,4),"holdout":(12,6,6)}
SEMANTICS="raw positive-class model score; not calibrated real-world malicious-intent probability"
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(v):return hashlib.sha256(v).hexdigest()
def dump(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(p,os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as f:json.dump(v,f,indent=2,allow_nan=False);f.write("\n")
def pred(p,t):
    return "guessing_pattern" if p>=t else "typical" if p<=1-t else "uncertain"
def values(v):
    if not isinstance(v,list) or len(v)!=9 or any(isinstance(x,bool) or not isinstance(x,(int,float)) or not math.isfinite(x) or x<0 for x in v):raise ValueError("Nine finite nonnegative features required")
    x=list(map(float,v))
    if any(abs(x[i]-round(x[i]))>1e-9 for i in [0,1,2,4,5,8]):raise ValueError("Count fields must be integral")
    if x[3]>1 or x[4]>x[0] or x[8]>x[1] or (x[0]==0 and x[8]!=0):raise ValueError("Inconsistent feature counts")
    if abs(x[3]-x[0]/max(1,x[0]+x[1]))>1e-7:raise ValueError("Inconsistent failure ratio")
    if x[7]>x[6]+1e-7 or (x[0]<2 and x[7]!=0):raise ValueError("Inconsistent failure gap")
    return x
def partition(rows,name):
    selected=[r for r in rows if r.get("split")==name]
    n,a,b=COUNTS[name]
    if len(selected)!=n:raise ValueError("Wrong split size")
    out=[{"episode_id":r["episode_id"],"split":name,"label":r["label"],"values":values(r.get("values"))}for r in selected]
    if any(r["label"] not in LABELS for r in out) or sum(r["label"]=="normal" for r in out)!=a or sum(r["label"]=="controlled_guess" for r in out)!=b:raise ValueError("Wrong label balance")
    return out
def arrays(rows):
    import numpy as np
    return np.asarray([r["values"]for r in rows],dtype=float),np.asarray([LABELS[r["label"]]for r in rows],dtype=int)
def metric(y,p,t):
    import numpy as np
    y=np.asarray(y)==1;flag=np.asarray(p)>=t
    tp=int((flag&y).sum());fp=int((flag&~y).sum());fn=int((~flag&y).sum());tn=int((~flag&~y).sum())
    return {"normal_n":fp+tn,"controlled_guess_n":tp+fn,"true_positive":tp,"false_positive":fp,"false_negative":fn,"true_negative":tn,
            "episode_fpr":fp/max(1,fp+tn),"episode_recall":tp/max(1,tp+fn),"uncertain_n":sum(pred(float(x),t)=="uncertain"for x in p)}
def rank(c):return (c["validation"]["episode_fpr"],0 if c["family"]=="logistic" else 1,-c["threshold"])
def lr():
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.linear_model import LogisticRegression
    return make_pipeline(StandardScaler(),LogisticRegression(**PARAMS))
def learned(m,family):
    if family=="logistic":
        s=m.named_steps["standardscaler"];r=m.named_steps["logisticregression"]
        return {"family":family,"mean":s.mean_.tolist(),"scale":s.scale_.tolist(),"coef":r.coef_[0].tolist(),"intercept":float(r.intercept_[0])}
    t=m.tree_
    return {"family":family,"left":t.children_left.tolist(),"right":t.children_right.tolist(),"feature":t.feature.tolist(),"cut":t.threshold.tolist(),"leaf_p":t.value[:,0,1].tolist()}
def fmt(x):return format(float(x),".17g")
def export_header(info,model_id,threshold):
    lines=["#ifndef RTSP_AUTH_V5_MODEL_H","#define RTSP_AUTH_V5_MODEL_H","#include <math.h>",
           '#define AUTH_MODEL_ID "'+model_id+'"',"static const double auth_threshold="+fmt(threshold)+";",
           "static const char *const auth_names[9]={"+",".join(json.dumps(f)for f in FEATURES)+"};"]
    if info["family"]=="logistic":
        for key in ["mean","scale","coef"]:lines.append("static const double auth_"+key+"[9]={"+",".join(map(fmt,info[key]))+"};")
        lines+=["static double auth_score(const double x[9]){double z="+fmt(info["intercept"])+";",
                "for(int i=0;i<9;i++) z+=((x[i]-auth_mean[i])/auth_scale[i])*auth_coef[i];",
                "if(z>=0) return 1.0/(1.0+exp(-z));","double e=exp(z);return e/(1.0+e);}"]
    else:
        for key in ["left","right","feature","cut","leaf_p"]:
            typ="int"if key in ["left","right","feature"]else"double"
            fun=(lambda v:str(int(v)))if typ=="int"else fmt
            lines.append("static const "+typ+" auth_"+key+"["+str(len(info[key]))+"]={"+",".join(map(fun,info[key]))+"};")
        lines+=["static double auth_score(const double x[9]){int n=0;while(auth_left[n]>=0){",
                "double v=(double)(float)x[auth_feature[n]];n=(v<=auth_cut[n])?auth_left[n]:auth_right[n];}return auth_leaf_p[n];}"]
    lines+=['static const char *auth_prediction(double p){if(p>=auth_threshold)return "guessing_pattern";if(p<=1.0-auth_threshold)return "typical";return "uncertain";}',"#endif"]
    return "\n".join(lines)+"\n"

SCORER=r'''#include <errno.h>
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
'''
def report_md(public,r):
    lines=["# RTSP episode model v5","","## Material Passport","- Origin Skill: experiment-agent","- Origin Mode: run",
           "- Origin Date: 2026-12-07 KST","- Verification Status: "+("LAB_ACCEPTANCE_ONLY"if r["lab_qualified"]else"NOT_LAB_QUALIFIED"),"",
           "This is a completed-episode pattern classifier, not a malicious-intent detector. No automatic promotion/blocking or Flow-head changes.","","## Validation"]
    for c in r["validation_candidates"]:
        m=c["validation"];lines.append("- "+c["family"]+" threshold"+str(c["threshold"])+": FP"+str(m["false_positive"])+"/4, detected"+str(m["true_positive"])+"/4, uncertain"+str(m["uncertain_n"])+".")
    if r["selection"]:
        s=r["selection"];lines+=["","Selection locked before holdout: "+s["family"]+", threshold"+str(s["threshold"])+". Model ID: "+s["model_id"]+"."]
    else:lines+=["","No eligible validation option. Holdout not evaluated; no model exported."]
    if r.get("holdout"):
        h=r["holdout"];lines+=["","## One-shot holdout","",
          "False alerts "+str(h["false_positive"])+"/6; controlled guessing detections "+str(h["true_positive"])+"/6; uncertain "+str(h["uncertain_n"])+".",
          "Lab gate: <=1 false alert, >=5 detections and C parity. lab_qualified="+str(r["lab_qualified"]).lower()+"."]
    for name,m in r.get("baseline_holdout",{}).items():
        lines.append("- "+name+": FP"+str(m["false_positive"])+"/6; detected"+str(m["true_positive"])+"/6.")
    lines+=["","## Limits","",
      "- Finalization waits at least10s after the final event, plus collection/scoring. Active duration excludes the idle wait.",
      "- Labels reflect predeclared controlled scenarios, not a count rule or a person's intent. Success is not automatically benign.",
      "- Identical observations can have different intentions; scores cannot establish malicious intent.",
      "- One camera/router and two client paths, only six episodes per holdout class: no field, school, clinical or population qualification.",
      "- Scores are raw positive-class model scores, not calibrated real-world attack probabilities.",
      "- The uncertain band is between 1-threshold and threshold. Inspect abstention coverage with false alarms and recall.",
      "- No holdout retuning or refitting; negative results retained. Existing Flow heads remain frozen.",
      "","## C runtime","",
      "Compile: gcc -O2 -std=c99 -Wall -Wextra -Werror scorer.c -lm -o scorer",
      "Input: exactly9floats as argv, or one whitespace-delimited9-number row per stdin line.",
      "Output JSON: model_id,score,threshold,prediction,features. Runtime needs no sklearn/joblib; pickle remains private.",""]
    (public/"REPORT.md").write_text("\n".join(lines).rstrip()+"\n")
def run(a):
    if not a.dataset.is_file():raise FileNotFoundError("No real dataset; no fitting")
    if any((a.output/n).exists()for n in ["run.started.json","selection.lock.json","report.json"]):raise ValueError("Use a fresh run directory; do not overwrite completed/interrupted runs")
    a.output.mkdir(parents=True,exist_ok=True,mode=0o700);a.output.chmod(0o700);a.public_output.mkdir(parents=True,exist_ok=True);os.umask(0o077)
    import numpy as np
    import joblib,sklearn
    from sklearn.tree import DecisionTreeClassifier
    started=time.monotonic()
    dump(a.output/"run.started.json",{"utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"pid":os.getpid(),"script_sha256":sha(Path(__file__).read_bytes())})
    d=json.loads(a.dataset.read_text());provenance=d.get("provenance",{})
    if d.get("schema_version")!=1 or d.get("features")!=FEATURES:raise ValueError("Schema/order mismatch")
    if provenance.get("episode_inactivity_seconds",0)<10 or not provenance.get("labels_from_predeclared_scenarios")or not provenance.get("controlled_lab"):raise ValueError("Completed real/scenario provenance required")
    rows=d.get("episodes",[])
    if len(rows)!=44 or any(not isinstance(r,dict)for r in rows):raise ValueError("Exactly44records required")
    ids=[r.get("episode_id")for r in rows]
    if any(not isinstance(i,str)or not i for i in ids)or len(set(ids))!=44:raise ValueError("Unique episode IDs required")
    if any(r.get("split")not in COUNTS for r in rows)or sum(r.get("split")=="holdout"for r in rows)!=12:raise ValueError("Unexpected splits")
    # Holdout features/labels are not accessed until the saved choice below.
    train=partition(rows,"train");val=partition(rows,"validation");dev=train+val
    X,y=arrays(train);V,vy=arrays(val);devsha=sha(canon(dev))
    models={"logistic":lr(),"tree":DecisionTreeClassifier(max_depth=3,min_samples_leaf=2,class_weight="balanced",random_state=17)}
    results=[];fit_warnings={}
    for family,m in models.items():
        print("[FIT]",family,flush=True)
        with warnings.catch_warnings(record=True)as caught:
            warnings.simplefilter("always");m.fit(X,y)
        fit_warnings[family]=[type(w.message).__name__+": "+str(w.message)for w in caught]
        vp=m.predict_proba(V)[:,1]
        for t in [.8,.9]:results.append({"family":family,"threshold":t,"validation":metric(vy,vp,t)})
    eligible=[c for c in results if c["validation"]["episode_recall"]>=.75]
    r={"schema_version":1,"features":FEATURES,"score_semantics":SEMANTICS,"validation_candidates":results,"fit_warnings":fit_warnings,
       "selection":None,"holdout":None,"baseline_holdout":{},"lab_qualified":False,"development_sha256":devsha,
       "no_automatic_promotion":True,"no_automatic_blocking":True,"holdout_used_for_selection":False,
       "environment":{"python":platform.python_version(),"sklearn":sklearn.__version__,"numpy":np.__version__}}
    if not eligible:
        r["status"]="validation_gate_failed";r["elapsed_seconds"]=time.monotonic()-started
        dump(a.output/"report.json",r);dump(a.public_output/"report.json",r);report_md(a.public_output,r)
        print("[NOT_QUALIFIED] validation failed; holdout unopened",flush=True);return 2
    chosen=min(eligible,key=rank);family=chosen["family"];threshold=chosen["threshold"];m=models[family]
    info=learned(m,family);model_id=sha(canon({"learned":info,"threshold":threshold,"features":FEATURES,"development_sha256":devsha,"seed":17}))
    choice={"family":family,"threshold":threshold,"model_id":model_id,"development_sha256":devsha,"holdout_read":False,
            "criterion":"minvalidationFPRsubjectrecall>=.75; tieLRthenhigherthreshold","utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    dump(a.output/"selection.lock.json",choice);dump(a.public_output/"selection.lock.json",choice);r["selection"]=choice
    joblib.dump({"model":m,"selection":choice,"features":FEATURES},a.output/"model.joblib");(a.output/"model.joblib").chmod(0o600)
    (a.public_output/"model.h").write_text(export_header(info,model_id,threshold));(a.public_output/"scorer.c").write_text(SCORER)
    binary=a.output/"scorer"
    subprocess.run(["gcc","-O2","-std=c99","-Wall","-Wextra","-Werror",str(a.public_output/"scorer.c"),"-lm","-o",str(binary)],check=True,timeout=60)
    count=lr();count.fit(X[:,[0]],y);cv=count.predict_proba(V[:,[0]])[:,1]
    count_options=[{"family":"logistic","threshold":t,"validation":metric(vy,cv,t)}for t in [.8,.9]]
    count_ok=[c for c in count_options if c["validation"]["episode_recall"]>=.75]
    ct=min(count_ok,key=rank)["threshold"]if count_ok else .9
    r["counts_only_validation"]={"features":["failure_count"],"candidates":count_options,"threshold":ct,"validation_qualified":bool(count_ok)}
    dump(a.output/"baseline.lock.json",r["counts_only_validation"])
    # The validation model and baseline operating point are now frozen.
    holdout=partition(rows,"holdout");H,hy=arrays(holdout);hp=m.predict_proba(H)[:,1];r["holdout"]=metric(hy,hp,threshold)
    baselines={"rule_failures_ge3":(H[:,0]>=3).astype(float),"rule_failures_ge3_no_later_success":((H[:,0]>=3)&(H[:,8]==0)).astype(float),
               "counts_only_logistic":count.predict_proba(H[:,[0]])[:,1]}
    r["baseline_holdout"]={name:metric(hy,p,ct if name=="counts_only_logistic"else.5)for name,p in baselines.items()}
    complete=dev+holdout;A,ay=arrays(complete);pp=m.predict_proba(A)[:,1]
    payload="\n".join(" ".join(fmt(v)for v in row)for row in A)+"\n"
    process=subprocess.run([str(binary)],input=payload,text=True,capture_output=True,check=True,timeout=30)
    output=[json.loads(line)for line in process.stdout.splitlines()]
    if len(output)!=44:raise ValueError("Wrong C row count")
    error=max(abs(float(row["score"])-float(p))for row,p in zip(output,pp));mismatch=sum(row["prediction"]!=pred(float(p),threshold)for row,p in zip(output,pp))
    parity={"rows":44,"maximum_absolute_score_error":error,"label_mismatches":mismatch,"tolerance":1e-9,"passed":error<=1e-9 and mismatch==0,"binary_sha256":sha(binary.read_bytes())}
    r["parity"]=parity;h=r["holdout"];r["lab_qualified"]=bool(h["false_positive"]<=1 and h["true_positive"]>=5 and parity["passed"])
    r["status"]="lab_gate_passed"if r["lab_qualified"]else"lab_gate_failed";r["holdout_retuned"]=False;r["elapsed_seconds"]=time.monotonic()-started
    unique={tuple(x)for x in A}
    r["duplicate_observations"]={"exact_vectors":len(A)-len(unique),"cross_label_vectors":sum(len({int(ay[i])for i,row in enumerate(A)if tuple(row)==k})>1 for k in unique)}
    metadata={"schema_version":1,"model_id":model_id,"family":family,"threshold":threshold,"features":FEATURES,"score_semantics":SEMANTICS,
              "prediction_labels":["guessing_pattern","typical","uncertain"],"completed_episode_inactivity_seconds":10,
              "lab_qualified":r["lab_qualified"],"field_qualified":False,"malicious_intent_qualified":False,"no_automatic_promotion":True,
              "qualification_scope":"44scriptedepisodes,onecamera/router,twoownedclientpaths","development_sha256":devsha,
              "holdout_sha256":sha(canon(holdout)),"model_header_sha256":sha((a.public_output/"model.h").read_bytes())}
    published={"schema_version":1,"features":FEATURES,"episodes":[{"episode_id":"ep"+str(i+1).zfill(3),"split":row["split"],"label":row["label"],"values":row["values"]}for i,row in enumerate(complete)],
               "provenance":{"source":"declared real OpenWrt authentication episodes","episode_inactivity_seconds":provenance["episode_inactivity_seconds"],
                             "labels_from_predeclared_scenarios":True,"controlled_lab":True,"one_camera":True,"one_router":True,"logical_client_paths":2,
                             "client_disjoint_holdout":bool(provenance.get("client_disjoint_holdout",False)),
                             "privacy":"derived numbers,scenario labels and split only; no address,user,credential or timestamp"}}
    for name,value in [("metadata.json",metadata),("parity.json",parity),("dataset.json",published),("report.json",r)]:dump(a.public_output/name,value)
    dump(a.output/"report.json",r);dump(a.output/"c_predictions.json",output);report_md(a.public_output,r)
    print("[COMPLETE]",json.dumps({"model":family,"threshold":threshold,"holdout":h,"parity":parity,"lab_qualified":r["lab_qualified"]}),flush=True)
    return 0 if r["lab_qualified"]else 2
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dataset",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--public-output",type=Path,required=True);a=p.parse_args()
    try:return run(a)
    except Exception as e:
        if a.output.exists():dump(a.output/"failure.json",{"status":"execution_failed","error_type":type(e).__name__,"lab_qualified":False,"no_automatic_promotion":True})
        print("[FAILED]",type(e).__name__,file=sys.stderr);return 3
if __name__=="__main__":raise SystemExit(main())
