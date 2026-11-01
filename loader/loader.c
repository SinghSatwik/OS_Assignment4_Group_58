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
