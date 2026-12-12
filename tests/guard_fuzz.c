/* every record parsed from a buffer that ends at a guard page: any over-read faults */
#include "ntfs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
int main(int ac, char **av) {
  FILE *f = fopen(av[1], "rb"); long mft = atol(av[2]); int nrec = atoi(av[3]), runs = atoi(av[4]), i, k;
  uint8_t *pg = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *b = pg + 4096 - 1024, *orig = malloc(1024 * nrec);
  ntfs_vol v; ntfs_entry *e = malloc(sizeof *e);
  mprotect(pg + 4096, 4096, PROT_NONE);
  fseek(f, mft, SEEK_SET); if (fread(orig, 1024, nrec, f) != (size_t)nrec) return 1;
  memset(&v, 0, sizeof v); v.rec_size = 1024; srand(9);
  for (i = 0; i < runs; i++) {
    memcpy(b, orig + 1024 * (rand() % nrec), 1024);
    for (k = rand() % 8 + 1; k; k--) b[0x30 + rand() % (1024 - 0x30)] = (uint8_t)(rand() % 4 ? rand() : 0xFF);
    ntfs_parse_entry(&v, 0, b, e);
  }
  printf("guard-page fuzz: %d mutated records parsed, no fault\n", runs); return 0;
}
