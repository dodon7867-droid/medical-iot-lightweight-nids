#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>

#include "k12_T1.h"
#include "k12_T2.h"
#include "k12_T3.h"

int main(int argc, char **argv)
{
    if (argc != 2 || sizeof(float) != 4)
        return 1;

    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 1;

    float x[12];
    size_t row = 0, bytes;

    puts("Row,T1,T2,T3");

    while ((bytes = fread(x, 1, sizeof(x), f)) > 0) {
        if (bytes != sizeof(x)) {
            fclose(f);
            return 1;
        }

        printf("%zu,%" PRId32 ",%" PRId32 ",%" PRId32 "\n",
               ++row,
               k12_T1_predict(x, 12),
               k12_T2_predict(x, 12),
               k12_T3_predict(x, 12));
    }

    int failed = ferror(f);
    fclose(f);
    return failed || row == 0;
}
