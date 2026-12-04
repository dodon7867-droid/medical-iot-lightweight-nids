#include <stdio.h>
#include "model_bundle.h"
int main(int argc,char **argv) {
    if(argc!=2 || sizeof(float)!=4) return 2;
    FILE *input=fopen(argv[1],"rb");
    if(!input) return 2;
    float x[NIDS_N_FEATURES];
    NidsPrediction prediction[NIDS_N_HEADS];
    size_t bytes,rows=0;
    puts("flood,guess,stage");
    while((bytes=fread(x,1,sizeof(x),input))>0) {
        if(bytes!=sizeof(x) || nids_predict_all(x,NIDS_N_FEATURES,prediction)) {fclose(input);return 1;}
        printf("%d,%d,%d\n",prediction[0].class_id,prediction[1].class_id,prediction[2].class_id);
        rows++;
    }
    int failed=ferror(input);fclose(input);return failed || !rows;
}
