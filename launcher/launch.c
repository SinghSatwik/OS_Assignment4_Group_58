#include "loader.h"

int main(int argc, char** argv) 
{
  /* 1. carry out necessary checks on the input ELF file
  Check whether the user has provided exactly one ELF excecutable*/
  if(argc != 2) {
    printf("Usage: %s <ELF Executable> \n",argv[0]);
    exit(1);
  }
  

  /* 2. passing it to the loader for carrying out the loading/execution
  pass the ELF executable to the loader*/
  load_and_run_elf(argv[1]);


  /*3. invoke the cleanup routine inside the loader  
  release allocated memory and close the file*/
  loader_cleanup();
  
  return 0;
}
