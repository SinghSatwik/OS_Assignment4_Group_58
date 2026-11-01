#invoke make inside following directories and in this order: loader, launch, fib
#move the lib_simpleloader.so and launch binaries inside bin directory
all:
	$(MAKE) -C loader
	$(MAKE) -C launcher
	$(MAKE) -C test

#Provide the command for cleanup
clean:
	$(MAKE) -C loader clean
	$(MAKE) -C launcher clean
	$(MAKE) -C test clean