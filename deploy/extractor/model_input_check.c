#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>

#include "nf.h"
#include "tree_flood.h"
#include "tree_guess.h"
#include "tree_stage.h"

int main(int argc, char **argv)
{
    if (argc != 2 || sizeof(float) != 4)
        return 1;

    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 1;

    float x[NF];
    size_t row = 0, bytes;

    puts("Row,flood,guess,stage");

    while ((bytes = fread(x, 1, sizeof(x), f)) > 0) {
        if (bytes != sizeof(x)) {
            fclose(f);
            return 1;
        }

        printf("%zu,%" PRId32 ",%" PRId32 ",%" PRId32 "\n",
               ++row,
               tree_flood_predict(x, NF),
               tree_guess_predict(x, NF),
               tree_stage_predict(x, NF));
    }

    int failed = ferror(f);
    fclose(f);
    return failed || row == 0;
}
