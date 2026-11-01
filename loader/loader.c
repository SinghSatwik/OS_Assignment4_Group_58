#include "loader.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <elf.h>

// Global variables for ELF structures and file descriptor
Elf32_Ehdr *ehdr = NULL;
Elf32_Phdr *phdr = NULL;
int fd = -1;

// Global variables to track stats required by assignment
int page_faults = 0;
int page_allocs = 0;
int internal_frag_bytes = 0;
int page_size = 4096; // Standard 4KB page size

// Function to cleanup memory and open file descriptors
void loader_cleanup() {
    if (ehdr != NULL) {
        free(ehdr);
        ehdr = NULL;
    }
    if (phdr != NULL) {
        free(phdr);
        phdr = NULL;
    }
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

// Function to check if faulting address lies within a PT_LOAD segment
static Elf32_Phdr* find_segment(uint32_t addr) {
    if (addr == 0) {
        return NULL;
    }

    for (int i = 0; i < ehdr->e_phnum; i++) {
        // Only check segments of type PT_LOAD
        if (phdr[i].p_type == PT_LOAD) {
            uint32_t start = phdr[i].p_vaddr;
            uint32_t end = start + phdr[i].p_memsz;

            if (addr >= start && addr < end) {
                return &phdr[i]; // Matching segment found
            }
        }
    }
    return NULL; // Address not found in any segment
}


 //* Calculate how many bytes in the 4KB page are actually used by PT_LOAD segments.
 //* Any unused space inside the allocated 4KB page counts as internal fragmentation.
 
static int covered_bytes(uint32_t page_start) {
    int total_used = 0;
    uint32_t page_end = page_start + page_size;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) {
            continue;
        }

        uint32_t seg_start = phdr[i].p_vaddr;
        uint32_t seg_end = seg_start + phdr[i].p_memsz;

        uint32_t overlap_start = seg_start > page_start ? seg_start : page_start;
        uint32_t overlap_end = seg_end < page_end ? seg_end : page_end;

        if (overlap_end > overlap_start) {
            total_used += (overlap_end - overlap_start);
        }
    }
    return total_used;
}


 //* Fill the newly mapped 4KB memory page with contents from the ELF executable file.
 
static int fill_page(uint32_t page_start) {
    uint32_t page_end = page_start + page_size;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) {
            continue;
        }

        uint32_t seg_start = phdr[i].p_vaddr;
        uint32_t file_end = seg_start + phdr[i].p_filesz;

        uint32_t load_start = seg_start > page_start ? seg_start : page_start;
        uint32_t load_end = file_end < page_end ? file_end : page_end;

        if (load_end > load_start) {
            off_t file_offset = phdr[i].p_offset + (load_start - seg_start);
            size_t bytes_to_read = load_end - load_start;

            ssize_t bytes_read = pread(fd, (void *)load_start, bytes_to_read, file_offset);
            if (bytes_read < 0 || (size_t)bytes_read != bytes_to_read) {
                return -1;
            }
        }
    }
    return 0;
}

// Signal handler for handling segmentation fault (Page Fault)
static void my_handler(int signal, siginfo_t* info, void* context) {
    if (signal == SIGSEGV) {
        if (info == NULL) {
            exit(1);
        }

        uint32_t fault_addr = (uint32_t)(uintptr_t)info->si_addr;
        Elf32_Phdr* seg = find_segment(fault_addr);

        if (seg == NULL) {
            perror("Segmentation fault: Invalid address access");
            exit(139);
        }

        page_faults++;

        uint32_t page_start = fault_addr & ~(page_size - 1);

        void *mapped_mem = mmap((void*)page_start, page_size,
                                PROT_READ | PROT_WRITE | PROT_EXEC,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                                -1, 0);

        if (mapped_mem == MAP_FAILED) {
            perror("mmap failed");
            exit(1);
        }

        if (fill_page(page_start) != 0) {
            perror("Failed to fill page from file");
            exit(1);
        }

        page_allocs++;
        internal_frag_bytes += (page_size - covered_bytes(page_start));
    }
}
//=======================================================================================================================

// Function to load ELF header and start execution
void load_and_run_elf(char* exe) {
    fd = open(exe, O_RDONLY);
    if (fd < 0) {
        perror("Failed to open file");
        exit(1);
    }

    ehdr = (Elf32_Ehdr*)malloc(sizeof(Elf32_Ehdr));
    if (ehdr == NULL) {
        perror("malloc failed for ehdr");
        exit(1);
    }

    if (read(fd, ehdr, sizeof(Elf32_Ehdr)) != sizeof(Elf32_Ehdr)) {
        perror("Error reading ELF header");
        exit(1);
    }

    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS32) {
        perror("Not a valid 32-bit ELF file");
        exit(1);
    }

    if (ehdr->e_phnum == 0) {
        perror("No program headers");
        exit(1);
    }

    size_t phdr_size = ehdr->e_phnum * sizeof(Elf32_Phdr);
    phdr = (Elf32_Phdr*)malloc(phdr_size);
    if (phdr == NULL) {
        perror("malloc failed for phdr");
        exit(1);
    }

    if (pread(fd, phdr, phdr_size, ehdr->e_phoff) != (ssize_t)phdr_size) {
        perror("Failed to read program headers");
        exit(1);
    }

    if (find_segment(ehdr->e_entry) == NULL) {
        perror("Entry point not in PT_LOAD segment");
        exit(1);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = my_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGSEGV, &sa, NULL) < 0) {
        perror("sigaction setup failed");
        exit(1);
    }

    int (*_start)(void) = (int (*)(void))(uint32_t)ehdr->e_entry;
    int result = _start();

    printf("User _start return value = %d\n", result);
    printf("Total page faults: %d\n", page_faults);
    printf("Total page allocations: %d\n", page_allocs);
    printf("Total internal fragmentation: %.2f KB\n", internal_frag_bytes / 1024.0);

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD) {
            uint32_t start = phdr[i].p_vaddr & ~(page_size - 1);
            uint32_t end = (phdr[i].p_vaddr + phdr[i].p_memsz + page_size - 1) & ~(page_size - 1);
            munmap((void*)start, end - start);
        }
    }

    loader_cleanup();
}
