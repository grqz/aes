CC = clang
CFLAGS ?= -std=c23 -O3
LD = ld.lld
LDFLAGS ?=
NASM ?= nasm
NASMFLAGS ?= -felf64
UNBENCH ?= unbench

ifndef GRQZ_BENCH_OBJ
$(error get bench.S from the author or polyfill it yourself)
endif

.PHONY: all run clean bench
all: ghash aes_test
ghash.o: ghash.S
	$(NASM) $(NASMFLAGS) $^ -o $@

ghash: ghash.o ghash.c
	$(CC) $(CFLAGS) $^ -o $@

aes_test: ghash.o aes.c
	$(CC) $(CFLAGS) -DAES_TEST_ASM $^ -o $@

run: aes_test ghash
	./aes_test
	./ghash

clean:
	rm aes_test
	rm ghash
	rm ghash.o

bench: bench/ghash.S ghash.o
	@# vars: MODE, ITER?, UNRL?, BYTE? OR UNIT?, CORE?, PERF?
	@: $(or $(MODE),$(error MODE not set))
	@: $(if $(and $(BYTE),$(UNIT)),$(error both BYTE and UNIT set))
	OUT=$$(echo $$MODE | tr '[:upper:]' '[:lower:]'); \
	$(NASM) $(NASMFLAGS) \
		-DBENCH_MODE=B_$(MODE) \
		$(if $(ITER),-DBENCH_ITER=$(ITER)) \
		$(if $(UNRL),-DBENCH_UNROLL=$(UNRL)) \
		$< -o bench/$$OUT.o; \
	$(LD) $(LDFLAGS) \
		bench/$$OUT.o ghash.o $(GRQZ_BENCH_OBJ) \
		-o bench/$$OUT; \
	taskset -c $(or $(CORE),0) \
		$(if $(PERF),perf $(PERF)) \
		bench/$$OUT | unbench \
		$(if $(ITER),-i $(ITER)) \
		$(if $(UNRL),-u $(UNRL)) \
		$(if $(BYTE),-b -s $(BYTE)) \
		$(if $(UNIT),-s $(UNIT))
