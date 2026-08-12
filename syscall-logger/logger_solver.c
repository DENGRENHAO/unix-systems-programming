#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <netdb.h>

char *config_file = NULL;
char *log_file = NULL;
char *ld_preload_path = NULL;
char **open_blacklist = NULL;
char **read_blacklist = NULL;
char **write_blacklist = NULL;
char **connect_blacklist = NULL;
char **getaddrinfo_blacklist = NULL;
FILE *log_fp = NULL;

typedef FILE *(*fopen_t)(const char *pathname, const char *mode);
FILE *fopen(const char *pathname, const char *mode);

typedef struct Entry {
    FILE *fp;
    char *filename;
} Entry;

Entry *entries = NULL;

char **push_blacklist(FILE *fp) {
    char **blacklist = NULL;
    char *line = NULL;
    size_t len = 0;
    ssize_t read;
    int i = 0;
    while ((read = getline(&line, &len, fp)) != -1) {
        if (strstr(line, "END")) {
            break;
        }
        blacklist = realloc(blacklist, (i + 1) * sizeof(char *));
        blacklist[i] = strdup(line);
        i++;
    }
    blacklist = realloc(blacklist, (i + 1) * sizeof(char *));
    blacklist[i] = NULL;
    return blacklist;
}

void process_blacklist() {
    static FILE *(*fopen_orig)(const char *, const char *) = NULL;
    if (!fopen_orig) {
        fopen_orig = dlsym(RTLD_NEXT, "fopen");
    }
    FILE *fp = fopen_orig(config_file, "r");
    if (!fp) {
        fprintf(log_fp, "fopen config file: %s\n", strerror(errno));
        return;
    }
    char *line = NULL;
    size_t len = 0;
    ssize_t read;
    while ((read = getline(&line, &len, fp)) != -1) {
        if (strstr(line, "BEGIN open-blacklist")) {
            open_blacklist = push_blacklist(fp);
        } else if (strstr(line, "BEGIN read-blacklist")) {
            read_blacklist = push_blacklist(fp);
        } else if (strstr(line, "BEGIN write-blacklist")) {
            write_blacklist = push_blacklist(fp);
        } else if (strstr(line, "BEGIN connect-blacklist")) {
            connect_blacklist = push_blacklist(fp);
        } else if (strstr(line, "BEGIN getaddrinfo-blacklist")) {
            getaddrinfo_blacklist = push_blacklist(fp);
        }
    }
    fclose(fp);
}

void process_log() {
    if (log_file) {
        static FILE *(*fopen_orig)(const char *, const char *) = NULL;
        if (!fopen_orig) {
            fopen_orig = dlsym(RTLD_NEXT, "fopen");
        }
        log_fp = fopen_orig(log_file, "w");
        if (!log_fp) {
            fprintf(stderr, "fopen log: %s\n", strerror(errno));
            return;
        }
    } else {
        log_fp = stderr;
    }
}

__attribute__((constructor))
void init_logger() {
    config_file = getenv("CONFIG_FILE");
    log_file = getenv("OUTPUT_FILE");
    ld_preload_path = getenv("LD_PRELOAD");
    process_blacklist();
    process_log();
    entries = malloc(4096 * sizeof(Entry));
}

int match_with_wildcard(const char *str, const char *pattern) {
    if (!*pattern || *pattern == '\n') {
        return !*str;
    }
    if (*pattern == '*') {
        return match_with_wildcard(str, pattern + 1) || (*str && match_with_wildcard(str + 1, pattern));
    }
    return (*str == *pattern) && match_with_wildcard(str + 1, pattern + 1);
}

FILE *fopen(const char *filename, const char *mode) {
    static FILE *(*fopen_orig)(const char *, const char *) = NULL;
    if (!fopen_orig) {
        fopen_orig = dlsym(RTLD_NEXT, "fopen");
    }

    // check symbol link
    char real_path[4096];
    realpath(filename, real_path);

    if (open_blacklist) {
        for (int i = 0; open_blacklist[i]; i++) {
            if (real_path[0] == '/' && real_path[1] == 'u' && real_path[2] == 's' && real_path[3] == 'r' && real_path[4] == '/') {
                if (match_with_wildcard(real_path + 4, open_blacklist[i])) {
                    errno = EACCES;
                    fprintf(log_fp, "[logger] fopen(\"%s\", \"%s\") = 0x0\n", filename, mode);
                    return NULL;
                }
            } else if (match_with_wildcard(real_path, open_blacklist[i])) {
                errno = EACCES;
                fprintf(log_fp, "[logger] fopen(\"%s\", \"%s\") = 0x0\n", filename, mode);
                return NULL;
            }
        }
    }

    FILE *fp = fopen_orig(filename, mode);
    fprintf(log_fp, "[logger] fopen(\"%s\", \"%s\") = %p\n", filename, mode, fp);

    // store the file pointer and filename
    for (int i = 0; i < 4096; i++) {
        if (!entries[i].fp) {
            entries[i].fp = fp;
            entries[i].filename = strdup(filename);
            break;
        }
    }

    return fp;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    static size_t (*fwrite_orig)(const void *, size_t, size_t, FILE *) = NULL;
    if (!fwrite_orig) {
        fwrite_orig = dlsym(RTLD_NEXT, "fwrite");
    }

    char *filename = NULL;
    for (int i = 0; i < 4096; i++) {
        if (entries[i].fp == stream) {
            filename = entries[i].filename;
            break;
        }
    }

    // reserve escape characters in ptr
    char *escaped_ptr = malloc(4096);
    int sz = 0;
    for (int i = 0; i < 4096; i++) {
        if (((char *)ptr)[i] == '\n') {
            escaped_ptr[sz++] = '\\';
            escaped_ptr[sz++] = 'n';
        } else if (((char *)ptr)[i] == '\t') {
            escaped_ptr[sz++] = '\\';
            escaped_ptr[sz++] = 't';
        } else if (((char *)ptr)[i] == '\0') {
            break;
        } else {
            escaped_ptr[sz++] = ((char *)ptr)[i];
        }
    }
    escaped_ptr[sz] = '\0';
    

    // write_log_fp: {pid}-{filename}-write.log
    char *write_log_filename = malloc(4096);
    char *last_slash = strrchr(filename, '/');
    // remove file extension from filename
    char *dot = strrchr(filename, '.');
    if (dot) {
        *dot = '\0';
    }

    sprintf(write_log_filename, "%d-%s-write.log", getpid(), last_slash ? last_slash + 1 : filename);

    static FILE *(*fopen_orig)(const char *, const char *) = NULL;
    if (!fopen_orig) {
        fopen_orig = dlsym(RTLD_NEXT, "fopen");
    }

    FILE *write_log_fp = fopen_orig(write_log_filename, "a");

    if (write_blacklist) {
        for (int i = 0; write_blacklist[i]; i++) {
            if (match_with_wildcard(filename, write_blacklist[i])) {
                errno = EACCES;
                fprintf(log_fp, "[logger] fwrite(\"%s\", %zu, %zu, %p) = 0\n", (char *)escaped_ptr, size, nmemb, stream);
                return 0;
            }
        }
    }

    size_t ret = fwrite_orig(ptr, size, nmemb, stream);
    fprintf(log_fp, "[logger] fwrite(\"%s\", %zu, %zu, %p) = %zu\n", (char *)escaped_ptr, size, nmemb, stream, ret);

    for (int i = 0; i < ret; i++) {
        fprintf(write_log_fp, "%c", ((char *)ptr)[i]);
    }
    fclose(write_log_fp);

    return ret;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    static size_t (*fread_orig)(void *, size_t, size_t, FILE *) = NULL;
    if (!fread_orig) {
        fread_orig = dlsym(RTLD_NEXT, "fread");
    }

    // read_log_fp: {pid}-{filename}-read.log
    char *read_log_filename = malloc(4096);
    char *filename = NULL;
    for (int i = 0; i < 4096; i++) {
        if (entries[i].fp == stream) {
            filename = entries[i].filename;
            break;
        }
    }
    char *last_slash = strrchr(filename, '/');
    // remove file extension from filename
    char *dot = strrchr(filename, '.');
    if (dot) {
        *dot = '\0';
    }

    sprintf(read_log_filename, "%d-%s-read.log", getpid(), last_slash ? last_slash + 1 : filename);

    static FILE *(*fopen_orig)(const char *, const char *) = NULL;
    if (!fopen_orig) {
        fopen_orig = dlsym(RTLD_NEXT, "fopen");
    }
    FILE *read_log_fp = fopen_orig(read_log_filename, "a");

    size_t ret = fread_orig(ptr, size, nmemb, stream);
    if (read_blacklist) {
        char *read_blacklist_str = read_blacklist[0];
        // remove newline character
        read_blacklist_str[strlen(read_blacklist_str) - 1] = '\0';
        if (strstr(ptr, read_blacklist_str)) {
            errno = EACCES;
            fprintf(log_fp, "[logger] fread(%p, %zu, %zu, %p) = 0\n", ptr, size, nmemb, stream);

            ((char *)ptr)[0] = '\0';

            return 0;
        }
    }

    fprintf(log_fp, "[logger] fread(%p, %zu, %zu, %p) = %zu\n", ptr, size, nmemb, stream, ret);
    
    for (int i = 0; i < ret; i++) {
        fprintf(read_log_fp, "%c", ((char *)ptr)[i]);
    }
    fclose(read_log_fp);

    return ret;
}


int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    static int (*getaddrinfo_orig)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
    if (!getaddrinfo_orig) {
        getaddrinfo_orig = dlsym(RTLD_NEXT, "getaddrinfo");
    }

    if (getaddrinfo_blacklist) {
        for (int i = 0; getaddrinfo_blacklist[i]; i++) {
            if (match_with_wildcard(node, getaddrinfo_blacklist[i])) {
                fprintf(log_fp, "[logger] getaddrinfo(\"%s\", %p, %p,%p) = -1\n", node, service, hints, res);
                return EAI_NONAME;
            }
        }
    }

    int ret = getaddrinfo_orig(node, service, hints, res);
    fprintf(log_fp, "[logger] getaddrinfo(\"%s\", %p, %p,%p) = %d\n", node, service, hints, res, ret);

    return ret;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    static int (*connect_orig)(int, const struct sockaddr *, socklen_t) = NULL;
    if (!connect_orig) {
        connect_orig = dlsym(RTLD_NEXT, "connect");
    }

    struct sockaddr_in *addr_in = (struct sockaddr_in *)addr;
    char ipstr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(addr_in->sin_addr), ipstr, sizeof(ipstr));
    if (connect_blacklist) {
        for (int i = 0; connect_blacklist[i]; i++) {
            if (match_with_wildcard(ipstr, connect_blacklist[i])) {
                errno = ECONNREFUSED;
                fprintf(log_fp, "[logger] connect(%d, \"%s\", %d) = -1\n", sockfd, ipstr, addrlen);
                return -1;
            }
        }
    }

    int ret = connect_orig(sockfd, addr, addrlen);
    fprintf(log_fp, "[logger] connect(%d, \"%s\", %d) = %d\n", sockfd, ipstr, addrlen, ret);
    return ret;
}

int system(const char *command) {
    static int (*system_orig)(const char *) = NULL;
    if (!system_orig) {
        system_orig = dlsym(RTLD_NEXT, "system");
    }

    int ret = system_orig(command);
    fprintf(log_fp, "[logger] system(\"%s\") = %d\n", command, ret);
    return ret;
}