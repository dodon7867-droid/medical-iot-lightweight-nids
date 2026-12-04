/* In-memory inference cost; excludes feature extraction, I/O and alert latency. */
#include "model_bundle.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>

static float rows[10000][NIDS_N_FEATURES];
static uint64_t ns(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) exit(2);
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
int main(int argc,char **argv) {
    if(argc!=2)return 2;
    FILE *input=fopen(argv[1],"rb");if(!input)return 2;
    size_t n=fread(rows,sizeof(rows[0]),10000,input);
    int failed=ferror(input);fclose(input);
    if(failed || !n)return 2;
    NidsPrediction predictions[NIDS_N_HEADS];
    volatile uint64_t checksum=0;
    for(size_t i=0;i<n;i++)if(nids_predict_all(rows[i],NIDS_N_FEATURES,predictions))return 2;
    double min=1e30,max=0,sum=0;
    for(int round=0;round<5;round++) {
        uint64_t start=ns();
        for(int repeat=0;repeat<10;repeat++)for(size_t i=0;i<n;i++) {
            if(nids_predict_all(rows[i],NIDS_N_FEATURES,predictions))return 2;
            for(int head=0;head<NIDS_N_HEADS;head++)checksum+=(unsigned)predictions[head].class_id;
        }
        double elapsed=(double)(ns()-start)/(10*n);
        if(elapsed<min)min=elapsed;
        if(elapsed>max)max=elapsed;
        sum+=elapsed;
    }
    printf("{\"rows\":%zu,\"rounds\":5,\"flows_per_round\":%zu,\"ns_per_flow_all_heads_mean\":%.3f,\"min\":%.3f,\"max\":%.3f,\"checksum\":%" PRIu64 "}\n",n,10*n,sum/5,min,max,checksum);
    return 0;
}
