NASM    = nasm
CXX     = g++
CXXFLAGS = -O2 -std=c++20 -Wall -pthread
LDFLAGS  = -pthread

all: mineral

asm/sha256_core.o: asm/sha256_core.asm
	$(NASM) -f elf64 -o $@ $<

mineral: src/mineral.cpp asm/sha256_core.o
	$(CXX) $(CXXFLAGS) -o $@ src/mineral.cpp asm/sha256_core.o $(LDFLAGS)

selftest: mineral
	./mineral --selftest

clean:
	rm -f mineral asm/*.o

.PHONY: all selftest clean
