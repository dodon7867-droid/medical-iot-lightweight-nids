CC ?= cc
EMLEARN_INC := $(shell python3 -c "import emlearn; print(emlearn.includedir)")
DETS := flood guess stage

.PHONY: check size clean

check: $(DETS:%=check_%)
	@for t in $(DETS); do ./check_$$t; done

check_%: check.c models/tree_%.h
	$(CC) -O2 -I$(EMLEARN_INC) -DDET=$* -include models/nf.h -include models/tree_$*.h check.c -o $@

size: $(DETS:%=size_%.o)
	size $^

size_%.o: model_only.c models/tree_%.h
	$(CC) -Os -c -I$(EMLEARN_INC) -DDET=$* -include models/nf.h -include models/tree_$*.h model_only.c -o $@

clean:
	rm -f $(DETS:%=check_%) $(DETS:%=size_%.o)
