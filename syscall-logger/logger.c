#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: ./logger config.txt [-o file] [-p sopath] command [arg1 arg2 ...]\n");
        return 1;
    }

    char *config_file = argv[1];
    char *so_path = "./logger.so";
    char *output_file = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "o:p:")) != -1) {
        switch (opt) {
            case 'o':
                output_file = optarg;
                break;
            case 'p':
                so_path = optarg;
                break;
            default:
                fprintf(stderr, "Usage: ./logger config.txt [-o file] [-p sopath] command [arg1 arg2 ...]\n");
                return 1;
        }
    }

    optind++;
    
    char *environ[] = {
        (char *)malloc(strlen("CONFIG_FILE=") + strlen(config_file) + 1),
        (char *)malloc(strlen("LD_PRELOAD=") + strlen(so_path) + 1),
        output_file ? (char *)malloc(strlen("OUTPUT_FILE=") + strlen(output_file) + 1) : NULL,
        NULL
    };

    if (!environ[0] || !environ[1] || (output_file && !environ[2])) {
        perror("Memory allocation failed");
        return 1;
    }

    sprintf(environ[0], "CONFIG_FILE=%s", config_file);
    sprintf(environ[1], "LD_PRELOAD=%s", so_path);
    if (output_file) {
        sprintf(environ[2], "OUTPUT_FILE=%s", output_file);
    }

    execve(argv[optind], &argv[optind], environ);

    return 0;
}