/* Streaming flow classifier and bounded alert filters. No firewall side effects. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "model_bundle.h"
#include "runtime_config.h"

#ifndef MAX_SOURCES
#define MAX_SOURCES 512
#endif
#define MAX_FIELDS 64
#define MAX_LINE 16384
#define QUEUE_SIZE 16
#define BEHAVIORS 7
#define MAX_CONNECTION_KEYS 256
typedef struct {int64_t seconds[QUEUE_SIZE],last;unsigned head,count;} Group;
typedef struct {uint32_t ip;int used;int64_t seen;unsigned streak;Group groups[BEHAVIORS];} Source;
typedef struct {uint32_t src,dst;unsigned port;int used;int64_t seen,last;int64_t times[32];unsigned head,count;} Connections;
static Source sources[MAX_SOURCES];
static Connections connections[MAX_CONNECTION_KEYS];
static const char *const behaviors[BEHAVIORS]={"Benign","Service flood","Login guess","Reconnaissance","Lateral movement","Exfiltration","Connection burst"};
static unsigned long long sequence,rows,invalid,negative,evictions,alerts;
static int replay;
static int64_t watermark=-1;

static int64_t realtime_us(void) {
    struct timespec value;clock_gettime(CLOCK_REALTIME,&value);
    return (int64_t)value.tv_sec*1000000+value.tv_nsec/1000;
}
static void json_string(const char *value) {
    putchar('"');
    for(const unsigned char *p=(const unsigned char*)value;*p;p++) {
        if(*p=='"' || *p=='\\') {putchar('\\');putchar(*p);}
        else if(*p<32) printf("\\u%04x",*p);
        else putchar(*p);
    }
    putchar('"');
}
static int split(char *line,char *values[MAX_FIELDS]) {
    line[strcspn(line,"\r\n")]=0;
    int count=0;char *cursor=line,*start;
    while((start=strsep(&cursor,","))!=NULL) {
        if(count==MAX_FIELDS) return -1;
        while(*start==' ' || *start=='\t') start++;
        size_t size=strlen(start);
        while(size && (start[size-1]==' ' || start[size-1]=='\t')) start[--size]=0;
        values[count++]=start;
    }
    return count;
}
static int find(char **fields,int n,const char *name) {
    for(int i=0;i<n;i++) if(!strcmp(fields[i],name)) return i;
    return -1;
}
static int number(const char *value,double *out) {
    char *end;errno=0;*out=strtod(value,&end);
    return !*value || *end || errno==ERANGE;
}
static int integer(const char *value,unsigned maximum,unsigned *out) {
    char *end;errno=0;unsigned long parsed=strtoul(value,&end,10);
    if(!*value || *value=='-' || *end || errno || parsed>maximum) return -1;
    *out=(unsigned)parsed;return 0;
}
static int allowed(uint32_t src,uint32_t dst,unsigned port,unsigned proto) {
    const size_t count=ALLOW_RULE_COUNT;
    for(size_t i=0;i<count;i++) {
        const AllowRule *rule=&allow_rules[i];
        if((src&rule->src_mask)==rule->src && (dst&rule->dst_mask)==rule->dst &&
           (rule->port<0 || (unsigned)rule->port==port) && (rule->proto<0 || (unsigned)rule->proto==proto)) return 1;
    }
    return 0;
}
static Source *source_state(uint32_t ip,int64_t second) {
    size_t oldest=0;
    for(size_t i=0;i<MAX_SOURCES;i++) {
        if(sources[i].used && sources[i].ip==ip) {sources[i].seen=second;return &sources[i];}
        if(!sources[i].used) oldest=i;
        else if(sources[oldest].used && sources[i].seen<sources[oldest].seen) oldest=i;
    }
    Source *source=&sources[oldest];
    if(source->used) evictions++;
    memset(source,0,sizeof(*source));source->used=1;source->ip=ip;source->seen=second;
    for(int i=0;i<BEHAVIORS;i++) source->groups[i].last=-1;
    return source;
}
static int group(Group *state,int64_t second) {
    while(state->count && second-state->seconds[state->head]>ALERT_WINDOW_SECONDS) {
        state->head=(state->head+1)%QUEUE_SIZE;state->count--;
    }
    if(state->count==QUEUE_SIZE) {state->head=(state->head+1)%QUEUE_SIZE;state->count--;}
    state->seconds[(state->head+state->count)%QUEUE_SIZE]=second;state->count++;
    if(state->count>=ALERT_GROUP_M && (state->last<0 || second-state->last>ALERT_WINDOW_SECONDS)) {
        state->last=second;state->count=0;return 1;
    }
    return 0;
}
static unsigned connection_count(uint32_t src,uint32_t dst,unsigned port,int64_t second,int *hit) {
    size_t oldest=0;Connections *state=NULL;
    for(size_t i=0;i<MAX_CONNECTION_KEYS;i++) {
        Connections *candidate=&connections[i];
        if(candidate->used && candidate->src==src && candidate->dst==dst && candidate->port==port) {state=candidate;break;}
        if(!candidate->used) oldest=i;
        else if(connections[oldest].used && candidate->seen<connections[oldest].seen) oldest=i;
    }
    if(!state) {
        state=&connections[oldest];memset(state,0,sizeof(*state));
        state->used=1;state->src=src;state->dst=dst;state->port=port;state->last=-1;
    }
    state->seen=second;
    while(state->count && second-state->times[state->head]>60) {state->head=(state->head+1)%32;state->count--;}
    if(state->count==32) {state->head=(state->head+1)%32;state->count--;}
    state->times[(state->head+state->count)%32]=second;state->count++;
    *hit=state->count>=10 && (state->last<0 || second-state->last>60);
    if(*hit) state->last=second;
    return state->count;
}
static int behavior(const char *label) {
    if(!strcmp(label,"MQTT attack")) return 1;
    if(!strcmp(label,"Server SSH guess") || !strcmp(label,"Device PW guess")) return 2;
    if(!strcmp(label,"Reconnaissance")) return 3;
    if(!strcmp(label,"Lateral movement")) return 4;
    if(!strcmp(label,"Exfiltration")) return 5;
    return 0;
}
static void event(const char *type,unsigned long long row,const char *src,const char *dst,unsigned sport,unsigned dport,unsigned proto,
                  int64_t flow_time,int64_t decision,int which,int raw,int service,unsigned streak,unsigned count,NidsPrediction *pred,const float *features) {
    printf("{\"type\":\"%s\",\"id\":\"%lld-%llu\",\"row\":%llu,\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,\"proto\":%u,"
           "\"flow_time_us\":%lld,\"decision_time_us\":%lld,\"raw_flag\":%s,\"allowed_service\":%s,\"streak\":%u,\"connection_count\":%u,\"behavior\":",
           type,(long long)flow_time,++sequence,row,src,dst,sport,dport,proto,(long long)flow_time,(long long)decision,
           raw?"true":"false",service?"true":"false",streak,count);
    json_string(behaviors[which]);printf(",\"origin\":\"%s\",\"models\":[",which==6?"connection_rule":"model");
    for(int h=0;h<NIDS_N_HEADS;h++) {
        if(h) putchar(',');
        printf("{\"head\":");json_string(nids_head_names[h]);printf(",\"label\":");json_string(nids_class_name(h,pred[h].class_id));
        printf(",\"class_id\":%d,\"class_probability\":%.9g,\"attack_probability\":%.9g}",pred[h].class_id,pred[h].class_probability,pred[h].attack_probability);
    }
    printf("],\"model_id\":\"%s\",\"features\":{",MODEL_BUNDLE_ID);
    for(int f=0;f<NIDS_N_FEATURES;f++) {
        if(f) putchar(',');
        json_string(nids_feature_names[f]);printf(":%.9g",features[f]);
    }
    puts("}}");
}
int main(int argc,char **argv) {
    int response_jsonl=0;
    for(int a=1;a<argc;a++) {
        if(!strcmp(argv[a],"--replay")) replay=1;
        else if(!strcmp(argv[a],"--response-jsonl")) response_jsonl=1;
        else {fputs("usage: detector [--replay] [--response-jsonl]\n",stderr);return 2;}
    }
    char line[MAX_LINE],*fields[MAX_FIELDS];
    if(!fgets(line,sizeof(line),stdin)) return 2;
    int columns=split(line,fields),feature_indices[NIDS_N_FEATURES],time_columns[MAX_FIELDS],n_time=0;
    if(columns<6) return 2;
    for(int i=0;i<columns;i++) {
        for(int j=0;j<i;j++) if(!strcmp(fields[i],fields[j])) return 2;
        size_t length=strlen(fields[i]);
        if(strstr(fields[i],"IAT") || strstr(fields[i],"Duration") || (length>=2 && !strcmp(fields[i]+length-2,"/s"))) time_columns[n_time++]=i;
    }
    for(int f=0;f<NIDS_N_FEATURES;f++) {
        feature_indices[f]=find(fields,columns,nids_feature_names[f]);
        if(feature_indices[f]<0) {fputs("Missing model feature\n",stderr);return 2;}
    }
    int src_i=find(fields,columns,"Src IP"),dst_i=find(fields,columns,"Dst IP"),sp_i=find(fields,columns,"Src Port"),
        dp_i=find(fields,columns,"Dst Port"),proto_i=find(fields,columns,"Protocol"),ts_i=find(fields,columns,"Timestamp_us"),
        syn_i=find(fields,columns,"SYN Flag Cnt");
    if(src_i<0 || dst_i<0 || sp_i<0 || dp_i<0 || proto_i<0 || ts_i<0 || syn_i<0) return 2;
    setvbuf(stdout,NULL,_IOLBF,0);
    fprintf(stderr,"Native detector: features=%d streak=%d group=%d/%ds sources=%d config=%s mode=%s\n",
            NIDS_N_FEATURES,ALERT_STREAK_K,ALERT_GROUP_M,ALERT_WINDOW_SECONDS,MAX_SOURCES,ALERT_CONFIG_ID,replay?"replay":"live-arrival-time");
    if(!response_jsonl) printf("{\"type\":\"health\",\"status\":\"ready\",\"features\":%d,\"config_id\":\"%s\",\"model_id\":\"%s\"}\n",NIDS_N_FEATURES,ALERT_CONFIG_ID,MODEL_BUNDLE_ID);
    while(fgets(line,sizeof(line),stdin)) {
        if(!strchr(line,'\n') && !feof(stdin)) {invalid++;while(fgets(line,sizeof(line),stdin) && !strchr(line,'\n')) {} continue;}
        if(split(line,fields)!=columns) {invalid++;continue;}
        struct in_addr src,dst;unsigned sport,dport,proto;
        if(inet_pton(AF_INET,fields[src_i],&src)!=1 || inet_pton(AF_INET,fields[dst_i],&dst)!=1 ||
           integer(fields[sp_i],65535,&sport) || integer(fields[dp_i],65535,&dport) || integer(fields[proto_i],255,&proto) || (proto!=6 && proto!=17)) {invalid++;continue;}
        char *end;errno=0;int64_t timestamp=strtoll(fields[ts_i],&end,10);
        if(!*fields[ts_i] || *end || errno || timestamp<=0) {invalid++;continue;}
        int bad=0,neg=0;
        for(int j=0;j<n_time;j++) {double value;if(number(fields[time_columns[j]],&value)) bad=1;else if(value<0) neg=1;}
        if(bad) {invalid++;continue;}if(neg) {negative++;continue;}
        float x[NIDS_N_FEATURES];
        for(int f=0;f<NIDS_N_FEATURES;f++) {
            double value;
            if(number(fields[feature_indices[f]],&value)) {bad=1;break;}
            if(!isfinite(value)) value=-1;
            if(fabs(value)>FLT_MAX) {bad=1;break;}
            x[f]=(float)value;
        }
        double syn;
        if(bad || number(fields[syn_i],&syn)) {invalid++;continue;}
        /* Nonfinite/fractional counts remain model inputs after normalization,
         * but cannot constitute evidence of a TCP connection for the rule. */
        if(!isfinite(syn) || syn<1 || floor(syn)!=syn) syn=0;
        NidsPrediction pred[NIDS_N_HEADS];
        if(nids_predict_all(x,NIDS_N_FEATURES,pred)) return 2;
        int64_t decision=replay?timestamp:realtime_us(),second=decision/1000000;
        if(second<watermark && !response_jsonl) {invalid++;continue;}
        watermark=second;
        int which=0;
        /* Existing alert priority: stage > flood > guess. */
        const int order[3]={1,0,2};
        for(int j=0;j<3;j++) {int candidate=behavior(nids_class_name(order[j],pred[order[j]].class_id));if(candidate) which=candidate;}
        if(response_jsonl) {
            /* Raw one-row/one-behavior contract: response module owns filtering.
             * Preserve Benign and order; never forward our duplicate alert rows
             * or connection-count signal to the module's independent rule. */
            printf("{\"ts\":%lld,\"src\":\"%s\",\"dst\":\"%s\",\"dport\":%u,\"proto\":%u,\"label\":",
                   (long long)second,fields[src_i],fields[dst_i],dport,proto);
            json_string(which==3?"Recon":behaviors[which]);printf(",\"why\":{");
            for(int f=0;f<NIDS_N_FEATURES && f<8;f++) {
                if(f) putchar(',');
                json_string(nids_feature_names[f]);printf(":%.9g",x[f]);
            }
            puts("}}");rows++;continue;
        }
        Source *state=source_state(ntohl(src.s_addr),second);
        int raw=which!=0,service=allowed(ntohl(src.s_addr),ntohl(dst.s_addr),dport,proto);
        if(raw && !service) {if(state->streak<1000000) state->streak++;} else state->streak=0;
        int hit=0;unsigned count=0;
        if(proto==6 && syn>0 && (dport==21 || dport==22 || dport==23 || dport==554))
            count=connection_count(ntohl(src.s_addr),ntohl(dst.s_addr),dport,second,&hit);
        rows++;
        event("verdict",rows,fields[src_i],fields[dst_i],sport,dport,proto,timestamp,decision,which,raw,service,state->streak,count,pred,x);
        if(raw && !service && state->streak>=ALERT_STREAK_K && group(&state->groups[which],second)) {
            event("alert",rows,fields[src_i],fields[dst_i],sport,dport,proto,timestamp,decision,which,raw,service,state->streak,count,pred,x);alerts++;
        }
        if(hit && !service) {event("alert",rows,fields[src_i],fields[dst_i],sport,dport,proto,timestamp,decision,6,raw,service,state->streak,count,pred,x);alerts++;}
    }
    fprintf(stderr,"Detector rows=%llu alerts=%llu invalid=%llu negative_time=%llu state_evictions=%llu\n",rows,alerts,invalid,negative,evictions);
    return ferror(stdin) || ferror(stdout);
}
