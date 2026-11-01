#Create lib_simpleloader.so from loader.c
all: 
	gcc -m32 -fPIC -shared -o  ../bin/lib_simpleloader.so loader.c

#Provide the command for cleanup
clean:
	-@rm -f ../bin/lib_simpleloader.so