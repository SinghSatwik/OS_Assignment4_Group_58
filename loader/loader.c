/*
 * SimpleSmartLoader - lazy ELF32 loader
 *
 * Nothing is mapped up-front. The loader reads the ELF/program headers and
 * jumps to e_entry. The first touch of every unmapped page raises SIGSEGV;
 * our handler treats this as a page fault: it finds the PT_LOAD segment that
 * owns the faulting address, mmap()s exactly ONE 4 KB page there, fills it
 * from the ELF file, and returns so the faulting instruction is re-executed.
 */
#include "loader.h"
#include <signal.h>
#include <stdint.h>

#define PAGE_SIZE 4096UL
#define PAGE_MASK (~(PAGE_SIZE - 1))

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

Elf32_Ehdr *ehdr;
Elf32_Phdr *phdr;           /* whole program header table */
int fd = -1;

/* statistics */
static unsigned long page_faults = 0;
static unsigned long page_allocs = 0;
static unsigned long internal_frag_bytes = 0;

/*
 * Write a message from inside the signal handler (only async-signal-safe
 * calls allowed, so no printf).
 */
static void safe_write(const char *msg) {
  size_t n = strlen(msg);
  ssize_t r = write(STDERR_FILENO, msg, n);
  (void)r;
}

/*
 * Find the PT_LOAD segment whose virtual range [p_vaddr, p_vaddr+p_memsz)
 * contains addr. Returns NULL if none does.
 */
static Elf32_Phdr *find_segment(uintptr_t addr) {
  for (int i = 0; i < ehdr->e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    uintptr_t start = phdr[i].p_vaddr;
    uintptr_t end = start + phdr[i].p_memsz;
    if (addr >= start && addr < end) return &phdr[i];
  }
  return NULL;
}

/*
 * Bytes of the page [page, page+PAGE_SIZE) that are covered by any PT_LOAD
 * segment (memsz). The rest of the page is internal fragmentation.
 */
static unsigned long covered_bytes(uintptr_t page) {
  unsigned long used = 0;
  for (int i = 0; i < ehdr->e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    uintptr_t s = phdr[i].p_vaddr, e = s + phdr[i].p_memsz;
    uintptr_t lo = s > page ? s : page;
    uintptr_t hi = e < page + PAGE_SIZE ? e : page + PAGE_SIZE;
    if (hi > lo) used += hi - lo;
  }
  return used;
}

/*
 * Populate the freshly mapped (zero-filled) page with file contents.
 * Every segment overlapping the page is copied for its file-backed part
 * [p_vaddr, p_vaddr+p_filesz). Anything beyond p_filesz (.bss) stays zero
 * because anonymous memory is zero-initialised.
 */
static int fill_page(uintptr_t page) {
  for (int i = 0; i < ehdr->e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    uintptr_t s = phdr[i].p_vaddr, fe = s + phdr[i].p_filesz;
    uintptr_t lo = s > page ? s : page;
    uintptr_t hi = fe < page + PAGE_SIZE ? fe : page + PAGE_SIZE;
    if (hi <= lo) continue;
    off_t foff = phdr[i].p_offset + (lo - s);
    ssize_t n = pread(fd, (void *)lo, hi - lo, foff);
    if (n < 0 || (uintptr_t)n != hi - lo) return -1;
  }
  return 0;
}

/*
 * SIGSEGV handler = page-fault handler.
 */
static void my_handler(int sig, siginfo_t *info, void *ctx) {
  (void)sig; (void)ctx;
  uintptr_t addr = (uintptr_t)info->si_addr;

  /* Fault outside every segment: a genuine segmentation fault. */
  if (find_segment(addr) == NULL) {
    safe_write("Segmentation fault: address not in any PT_LOAD segment\n");
    _exit(139);
  }

  uintptr_t page = addr & PAGE_MASK;

  /* Map one page at the exact page-aligned virtual address. */
  void *p = mmap((void *)page, PAGE_SIZE,
                 PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == MAP_FAILED || (uintptr_t)p != page) {
    safe_write("Loader error: could not mmap page for faulting address\n");
    _exit(1);
  }

  if (fill_page(page) != 0) {
    safe_write("Loader error: could not copy segment data into page\n");
    _exit(1);
  }

  page_faults++;
  page_allocs++;
  internal_frag_bytes += PAGE_SIZE - covered_bytes(page);
  /* returning re-executes the faulting instruction */
}

/*
 * release memory and other cleanups
 */
void loader_cleanup() {
  free(ehdr);  ehdr = NULL;
  free(phdr);  phdr = NULL;
  if (fd >= 0) close(fd);
  fd = -1;
}

/*
 * Load (lazily) and run the ELF executable file
 */
void load_and_run_elf(char **exe) {
  fd = open(exe[1], O_RDONLY);
  if (fd < 0) { perror("File cannot be opened"); exit(1); }

  ehdr = (Elf32_Ehdr *)malloc(sizeof(Elf32_Ehdr));
  if (ehdr == NULL) { perror("malloc for ELF header failed"); exit(1); }

  if (read(fd, ehdr, sizeof(Elf32_Ehdr)) != (ssize_t)sizeof(Elf32_Ehdr)) {
    fprintf(stderr, "Incomplete or faulty ELF header\n"); exit(1);
  }

  /* sanity checks: must be a 32-bit executable ELF */
  if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
      ehdr->e_ident[EI_CLASS] != ELFCLASS32 ||
      ehdr->e_type != ET_EXEC) {
    fprintf(stderr, "Not a 32-bit ELF executable\n"); exit(1);
  }
  if (ehdr->e_phnum == 0) {
    fprintf(stderr, "No entries in Program Header table\n"); exit(1);
  }
  if (ehdr->e_phentsize != sizeof(Elf32_Phdr)) {
    fprintf(stderr, "Unexpected program header entry size\n"); exit(1);
  }

  /* read the whole program header table once; the handler reuses it */
  size_t ph_bytes = (size_t)ehdr->e_phnum * sizeof(Elf32_Phdr);
  phdr = (Elf32_Phdr *)malloc(ph_bytes);
  if (phdr == NULL) { perror("malloc for program headers failed"); exit(1); }
  if (pread(fd, phdr, ph_bytes, ehdr->e_phoff) != (ssize_t)ph_bytes) {
    fprintf(stderr, "Could not read program header table\n"); exit(1);
  }

  /* the entry point must lie in a PT_LOAD segment */
  if (find_segment(ehdr->e_entry) == NULL) {
    fprintf(stderr, "Entry point is not inside any PT_LOAD segment\n"); exit(1);
  }

  /* install the page-fault (SIGSEGV) handler */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = my_handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSEGV, &sa, NULL) < 0) {
    perror("sigaction failed"); exit(1);
  }

  /* jump straight to the entry point; nothing is mapped yet */
  int (*_start)(void) = (int (*)(void))(uintptr_t)ehdr->e_entry;
  int result = _start();
  printf("User _start return value = %d\n", result);

  /* report statistics */
  printf("Total page faults: %lu\n", page_faults);
  printf("Total page allocations: %lu\n", page_allocs);
  printf("Total internal fragmentation: %.2f KB\n",
         internal_frag_bytes / 1024.0);

  /* unmap every page we mapped (munmap on a hole is harmless) */
  for (int i = 0; i < ehdr->e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    uintptr_t s = phdr[i].p_vaddr & PAGE_MASK;
    uintptr_t e = (phdr[i].p_vaddr + phdr[i].p_memsz + PAGE_SIZE - 1) & PAGE_MASK;
    munmap((void *)s, e - s);
  }
}
