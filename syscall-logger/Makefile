all: logger.so logger

logger.so: logger_solver.c
	gcc -shared -fPIC -o logger.so logger_solver.c

logger: logger.c
	gcc -o logger logger.c

clean:
	rm -f logger.so logger