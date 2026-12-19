/* SPDX-License-Identifier: Apache-2.0
 * Experimental standalone SAPI. PHP bailouts and native code never enter Rust.
 * Linux only. Build against a matching upstream embed-enabled PHP installation.
 */
#define _GNU_SOURCE
#include <php.h>
#include <php_main.h>
#include <php_variables.h>
#include <rfc1867.h>
#include <SAPI.h>
#include <Zend/zend_signal.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <locale.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#include <arpa/inet.h>

#define META_MAX 16384u
#define BODY_MAX 1048576u
#define TRANSFER_MAX (64u * 1024u * 1024u)
static int input_fd, output_fd, root_fd;
static int spool_fd = -1, request_fd = -1, response_fd = -1;
static unsigned transfer_limit;
/* 13 fixed fields, followed by at most 32 name/value pairs. */
static char *fields[77], *query, *script_path, *script_name, *document_root;
static const char *upload_tmp_dir;
static int path_info_enabled;
static int request_started, request_shutting_down, aborting, cleaning_up;
static FILE *script_file;
static zend_file_handle script_handle;
static int script_handle_init;
static char path_info[8193], php_self[8193];
static size_t header_count;
static char environment_names[32][134];
static unsigned char *request_body, response_body[BODY_MAX], response_headers[META_MAX];
static size_t request_length, request_offset, response_length, headers_length;
static unsigned response_status;

static void cleanup_uploads(void) {
    if (request_started && !cleaning_up) {
        cleaning_up = 1;
        if (SG(rfc1867_uploaded_files)) {
            destroy_uploaded_files_hash();
        }
    }
}
static _Noreturn void fail_at(int line) {
    cleanup_uploads();
    /* Source location only: never emit PHP errors, input values or application data. */
    dprintf(STDERR_FILENO, "PHP worker boundary failure at line %d\n", line);
    _exit(74);
}
#define die() fail_at(__LINE__)
static uint32_t get32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put32(unsigned char *p, uint32_t value) {
    p[0] = (unsigned char)(value >> 24); p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8); p[3] = (unsigned char)value;
}
/* Only clean EOF before any frame bytes is reusable-process shutdown. */
static int read_all(void *buffer, size_t length, int eof_allowed) {
    unsigned char *p = buffer;
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = read(input_fd, p + offset, length - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0 && offset == 0 && eof_allowed) return 0;
        if (n <= 0) die();
        offset += (size_t)n;
    }
    return 1;
}
static void write_all(const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    while (length) {
        ssize_t n = write(output_fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) die();
        p += n; length -= (size_t)n;
    }
}
static void file_write(int fd, const void *buffer, size_t length) {
    const unsigned char *p = buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) die();
        p += n; length -= (size_t)n;
    }
}
static int anonymous_file(void) {
    int fd = openat(spool_fd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC | O_EXCL, 0600);
    if (fd < 0) die();
    return fd;
}
static int hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static unsigned port(const char *text) {
    unsigned value = 0;
    if (!*text) die();
    for (; *text; text++) {
        if (*text < '0' || *text > '9') die();
        value = value * 10 + (unsigned)(*text - '0');
        if (value > 65535) die();
    }
    if (!value) die();
    return value;
}
static void validate_context(void) {
    if ((strcmp(fields[5], "https") && strcmp(fields[5], "http")) ||
        (strcmp(fields[6], "HTTP/1.0") && strcmp(fields[6], "HTTP/1.1") && strcmp(fields[6], "HTTP/2.0")) ||
        !*fields[7] || strpbrk(fields[7], "@/?# ")) die();
    port(fields[8]); port(fields[10]);
    unsigned char address[16];
    if (inet_pton(AF_INET, fields[9], address) != 1 && inet_pton(AF_INET6, fields[9], address) != 1) die();
    if (inet_pton(AF_INET, fields[11], address) != 1 && inet_pton(AF_INET6, fields[11], address) != 1) die();
    const char *reserved[] = {
        "authorization", "content-type", "content-length", "cookie", "host", "proxy",
        "forwarded", "front-end-https", "x-real-ip", "cf-connecting-ip", "cf-connecting-ipv6",
        "cf-visitor", "true-client-ip", "x-original-url", "x-rewrite-url",
        "x-authenticated-user", "x-remote-user", "x-ssl-client-cert",
        "connection", "transfer-encoding", "trailer", "upgrade", "keep-alive",
        "proxy-authenticate", "proxy-authorization", "te"
    };
    for (size_t i = 0; i < header_count; i++) {
        const char *name = fields[13 + 2*i];
        size_t length = strlen(name);
        char canonical[129];
        for (size_t j = 0; j <= length; j++) canonical[j] = name[j] == '_' ? '-' : name[j];
        if (!length || !strncmp(canonical, "x-forwarded-", 12) || !strncmp(canonical, "x-zubio-", 8)) die();
        for (size_t j = 0; j < sizeof(reserved)/sizeof(reserved[0]); j++) if (!strcmp(canonical, reserved[j])) die();
        memcpy(environment_names[i], "HTTP_", 5);
        for (size_t j = 0; j < length; j++) {
            unsigned char c = (unsigned char)name[j];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) die();
            environment_names[i][5+j] = c == '-' ? '_' : (char)(c >= 'a' && c <= 'z' ? c - 32 : c);
        }
        environment_names[i][5+length] = 0;
        for (size_t j = 0; j < i; j++) if (!strcmp(environment_names[i], environment_names[j])) die();
    }
}
static char *next_field(const unsigned char *metadata, size_t metadata_length, size_t *offset, size_t limit) {
    if (metadata_length - *offset < 4) die();
    size_t length = get32(metadata + *offset); *offset += 4;
    if (length > limit || length > metadata_length - *offset) die();
    char *field = malloc(length + 1);
    if (!field) die();
    memcpy(field, metadata + *offset, length); field[length] = 0; *offset += length;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)field[i] < 32 || (unsigned char)field[i] == 127) die();
    return field;
}
static void validate_request(void) {
    const char *methods[] = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
        "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "MKCALENDAR", "ACL", "SEARCH"};
    int matched = 0;
    for (size_t i = 0; i < sizeof(methods)/sizeof(methods[0]); i++)
        if (!strcmp(fields[0], methods[i])) matched = 1;
    if (!matched || fields[1][0] != '/' || fields[1][1] == '/' || !fields[4][0]) die();
    for (size_t i = 0; fields[1][i]; i++) {
        unsigned char c = (unsigned char)fields[1][i];
        if (c >= 127 || c <= 32 || c == '#') die();
        if (c == '%' && fields[1][i+1] && fields[1][i+2]) {
            int hi = hex((unsigned char)fields[1][i+1]), lo = hex((unsigned char)fields[1][i+2]);
            if (hi >= 0 && lo >= 0 && (hi * 16 + lo < 32 || hi * 16 + lo == 127)) die();
        }
    }
}
static void validate_script_name(void) {
    size_t length = strlen(script_name);
    if (length < 5 || length > 8192 || script_name[0] != '/' ||
        strcmp(script_name + length - 4, ".php") || strstr(script_name, "//")) die();
    const char *segment = script_name + 1;
    for (const char *p = segment; ; p++) {
        unsigned char c = (unsigned char)*p;
        if (!c || c == '/') {
            size_t n = (size_t)(p - segment);
            if ((n == 1 && *segment == '.') || (n == 2 && !memcmp(segment, "..", 2))) die();
            if (!c) break;
            segment = p + 1;
        } else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) die();
    }
}
static void prepare_path_info(void) {
    path_info[0] = php_self[0] = 0;
    if (!path_info_enabled) return;
    size_t prefix = strlen(script_name), length = strcspn(fields[1], "?");
    if (length < prefix || memcmp(fields[1], script_name, prefix) ||
        (length > prefix && fields[1][prefix] != '/')) die();
    size_t written = 0;
    for (size_t i = prefix; i < length; i++) {
        unsigned char c = (unsigned char)fields[1][i];
        if (c == '%') {
            if (length - i < 3) die();
            int hi = hex((unsigned char)fields[1][i+1]), lo = hex((unsigned char)fields[1][i+2]);
            if (hi < 0 || lo < 0) die();
            c = (unsigned char)(hi * 16 + lo); i += 2;
            /* Decoding may not introduce a new path separator. */
            if (c == '/') die();
        }
        if (c < 32 || c == 127 || c == '\\' || written == sizeof(path_info) - 1) die();
        path_info[written++] = (char)c;
    }
    path_info[written] = 0;
    const char *segment = path_info;
    for (const char *p = segment; ; p++) {
        if (!*p || *p == '/') {
            size_t n = (size_t)(p - segment);
            if ((n == 1 && *segment == '.') || (n == 2 && !memcmp(segment, "..", 2)) ||
                (*p == '/' && p != path_info && n == 0)) die();
            if (!*p) break;
            segment = p + 1;
        }
    }
    if (prefix > sizeof(php_self) - 1 - written) die();
    memcpy(php_self, script_name, prefix);
    memcpy(php_self + prefix, path_info, written + 1);
}
static int read_request(void) {
    unsigned char frame[16], metadata[META_MAX];
    if (!read_all(frame, sizeof(frame), 1)) return 0;
    if (memcmp(frame, transfer_limit ? "ZPH3\x01\0\0\0" : "ZPH2\x01\0\0\0", 8)) die();
    size_t metadata_length = get32(frame + 8);
    request_length = get32(frame + 12);
    if (metadata_length > META_MAX || request_length > (transfer_limit ? transfer_limit : BODY_MAX)) die();
    read_all(metadata, metadata_length, 0);
    size_t offset = 0;
    const size_t limits[] = {16, 8192, 255, 4096, 255, 5, 8, 255, 5, 45, 5, 45, 4096};
    for (size_t i = 0; i < 13; i++) fields[i] = next_field(metadata, metadata_length, &offset, limits[i]);
    if (metadata_length - offset < 4) die();
    header_count = get32(metadata + offset); offset += 4;
    if (header_count > 32) die();
    for (size_t i = 0; i < header_count; i++) {
        fields[13 + 2*i] = next_field(metadata, metadata_length, &offset, 128);
        fields[14 + 2*i] = next_field(metadata, metadata_length, &offset, 4096);
    }
    if (offset != metadata_length) die();
    validate_request();
    validate_context();
    prepare_path_info();
    if (transfer_limit) {
        request_fd = anonymous_file(); response_fd = anonymous_file();
        unsigned char chunk[65536];
        for (size_t remaining = request_length; remaining; ) {
            size_t n = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
            read_all(chunk, n, 0); file_write(request_fd, chunk, n); remaining -= n;
        }
        if (lseek(request_fd, 0, SEEK_SET) != 0) die();
    } else {
        request_body = malloc(request_length ? request_length : 1);
        if (!request_body) die();
        read_all(request_body, request_length, 0);
    }
    request_offset = response_length = headers_length = 0;
    response_status = 200;
    const char *mark = strchr(fields[1], '?');
    query = strdup(mark ? mark + 1 : "");
    if (!query) die();
    return 1;
}
static size_t output(const char *data, size_t length) {
    if (aborting) return length;
    if (length > (transfer_limit ? transfer_limit : BODY_MAX) - response_length) die();
    if (transfer_limit) file_write(response_fd, data, length);
    else memcpy(response_body + response_length, data, length);
    response_length += length;
    return length;
}
static size_t read_post(char *buffer, size_t length) {
    if (length > request_length - request_offset) length = request_length - request_offset;
    if (transfer_limit) {
        size_t offset = 0;
        while (offset < length) {
            ssize_t n = read(request_fd, buffer + offset, length - offset);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) die();
            offset += (size_t)n;
        }
    } else memcpy(buffer, request_body + request_offset, length);
    request_offset += length;
    return length;
}
static char *cookies(void) { return fields[3]; }
static void register_variables(zval *array) {
    char length[32];
    snprintf(length, sizeof(length), "%zu", request_length);
    php_register_variable("REQUEST_METHOD", fields[0], array);
    php_register_variable("REQUEST_URI", fields[1], array);
    php_register_variable("QUERY_STRING", query, array);
    php_register_variable("CONTENT_TYPE", fields[2], array);
    php_register_variable("CONTENT_LENGTH", length, array);
    php_register_variable("HTTP_COOKIE", fields[3], array);
    php_register_variable("HTTP_HOST", fields[4], array);
    php_register_variable("SCRIPT_FILENAME", script_path, array);
    php_register_variable("SCRIPT_NAME", script_name, array);
    php_register_variable("PHP_SELF", path_info_enabled ? php_self : script_name, array);
    if (path_info_enabled) php_register_variable("PATH_INFO", path_info, array);
    php_register_variable("DOCUMENT_ROOT", document_root, array);
    php_register_variable("GATEWAY_INTERFACE", "CGI/1.1", array);
    php_register_variable("REQUEST_SCHEME", fields[5], array);
    php_register_variable("HTTPS", !strcmp(fields[5], "https") ? "on" : "off", array);
    php_register_variable("SERVER_PROTOCOL", fields[6], array);
    php_register_variable("SERVER_NAME", fields[7], array);
    php_register_variable("SERVER_PORT", fields[8], array);
    php_register_variable("REMOTE_ADDR", fields[9], array);
    php_register_variable("REMOTE_PORT", fields[10], array);
    php_register_variable("SERVER_ADDR", fields[11], array);
    if (*fields[12]) php_register_variable("HTTP_AUTHORIZATION", fields[12], array);
    php_register_variable("HTTP_X_FORWARDED_FOR", fields[9], array);
    php_register_variable("HTTP_X_FORWARDED_PROTO", fields[5], array);
    php_register_variable("HTTP_X_FORWARDED_HOST", fields[4], array);
    php_register_variable("HTTP_X_FORWARDED_PORT", fields[8], array);
    for (size_t i = 0; i < header_count; i++) php_register_variable(environment_names[i], fields[14 + 2*i], array);
    php_register_variable("SERVER_SOFTWARE", "zubio-phpd-prototype", array);
    /* No inherited environment or arbitrary HTTP_* fields, including HTTP_PROXY. */
}
static int send_headers(sapi_headers_struct *headers) {
    if (aborting) return SAPI_HEADER_SENT_SUCCESSFULLY;
    if (headers->http_response_code < 200 || headers->http_response_code > 599) die();
    response_status = (unsigned)headers->http_response_code;
    zend_llist_position pos;
    sapi_header_struct *header = zend_llist_get_first_ex(&headers->headers, &pos);
    size_t count = 0;
    int empty_length_seen = 0;
    while (header) {
        if (++count > 64 || META_MAX - headers_length < 2 || header->header_len > META_MAX - headers_length - 2) die();
        /* Application libraries sometimes attach a zero length to 204. The SAPI
         * owns HTTP framing: omit that field before the strict private protocol.
         * Never hide duplicate, malformed or nonzero lengths (or output bytes). */
        if (response_status == 204 && header->header_len >= 15 &&
            !strncasecmp(header->header, "Content-Length:", 15)) {
            if (empty_length_seen++) die();
            size_t begin = 15, end = header->header_len;
            while (begin < end && (header->header[begin] == ' ' || header->header[begin] == '\t')) begin++;
            while (end > begin && (header->header[end - 1] == ' ' || header->header[end - 1] == '\t')) end--;
            if (begin == end) die();
            for (size_t i = begin; i < end; i++) if (header->header[i] != '0') die();
            header = zend_llist_get_next_ex(&headers->headers, &pos);
            continue;
        }
        memcpy(response_headers + headers_length, header->header, header->header_len);
        headers_length += header->header_len;
        memcpy(response_headers + headers_length, "\r\n", 2); headers_length += 2;
        header = zend_llist_get_next_ex(&headers->headers, &pos);
    }
    if (META_MAX - headers_length < 2) die();
    memcpy(response_headers + headers_length, "\r\n", 2); headers_length += 2;
    return SAPI_HEADER_SENT_SUCCESSFULLY;
}
static void flush_output(void *context) { (void)context; /* intentionally buffered */ }
static void log_message(const char *message, int type) { (void)message; (void)type; }
static void request_header(zval *array, const char *name, char *value) {
    /* All names/values have bounded, NUL-terminated, independently validated storage.
     * PHP copies strings into the returned array; no request pointers escape. */
    sapi_add_request_header(name, (unsigned int)strlen(name), value, (unsigned int)strlen(value), array);
}
ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_request_headers, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()
static PHP_FUNCTION(zubio_request_headers) {
    ZEND_PARSE_PARAMETERS_NONE();
    array_init(return_value);
    if (!SG(server_context)) return;
    char length[32];
    snprintf(length, sizeof(length), "%zu", request_length);
    request_header(return_value, "CONTENT_LENGTH", length);
    if (*fields[2]) request_header(return_value, "CONTENT_TYPE", fields[2]);
    if (*fields[3]) request_header(return_value, "HTTP_COOKIE", fields[3]);
    request_header(return_value, "HTTP_HOST", fields[4]);
    if (*fields[12]) request_header(return_value, "HTTP_AUTHORIZATION", fields[12]);
    request_header(return_value, "HTTP_X_FORWARDED_FOR", fields[9]);
    request_header(return_value, "HTTP_X_FORWARDED_PROTO", fields[5]);
    request_header(return_value, "HTTP_X_FORWARDED_HOST", fields[4]);
    request_header(return_value, "HTTP_X_FORWARDED_PORT", fields[8]);
    for (size_t i = 0; i < header_count; i++) {
        request_header(return_value, environment_names[i], fields[14 + 2*i]);
    }
}
static const zend_function_entry request_functions[] = {
    ZEND_FALIAS(getallheaders, zubio_request_headers, arginfo_request_headers)
    ZEND_FALIAS(apache_request_headers, zubio_request_headers, arginfo_request_headers)
    ZEND_FE_END
};
static int startup(sapi_module_struct *module) { return php_module_startup(module, NULL); }
static sapi_module_struct module = {
    .name = "zubio", .pretty_name = "Zubio experimental isolated SAPI",
    .startup = startup, .shutdown = php_module_shutdown_wrapper,
    .ub_write = output, .flush = flush_output, .sapi_error = php_error,
    .send_headers = send_headers, .read_post = read_post, .read_cookies = cookies,
    .register_server_variables = register_variables, .log_message = log_message,
    .additional_functions = request_functions,
    .php_ini_ignore = 1, .php_ini_ignore_cwd = 1,
};
static void limit(int resource, rlim_t value) {
    struct rlimit bound = {value, value};
    if (setrlimit(resource, &bound)) die();
}
static int open_beneath(int dir, const char *path, int directory) {
    struct open_how how = {
        .flags = O_CLOEXEC | O_NOFOLLOW | (directory ? O_PATH | O_DIRECTORY : O_RDONLY | O_NONBLOCK),
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | (!directory && dir != AT_FDCWD ? RESOLVE_BENEATH : 0)
    };
    int fd = (int)syscall(SYS_openat2, dir, path, &how, sizeof(how));
    if (fd < 0) die();
    return fd;
}
int main(int argc, char **argv) {
    if (argc < 5 || argc > 25 || geteuid() == 0 || argv[1][0] != '/' || argv[2][0] == '/' ||
        strpbrk(argv[4], "\"\\\r\n") || !setlocale(LC_ALL, "C")) die();
    pid_t parent = getppid();
    if (parent == 1 || prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die();
    limit(RLIMIT_CORE, 0); limit(RLIMIT_NOFILE, 64);
#ifndef ZUBIO_PHPD_SANITIZER_TEST
    limit(RLIMIT_AS, 512u * 1024u * 1024u);
#endif
    /* Generous lifetime backstop; per-request CPU time is enforced via ITIMER_PROF. */
    limit(RLIMIT_CPU, 3600);
    signal(SIGPIPE, SIG_IGN);
    input_fd = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    output_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (input_fd < 0 || output_fd < 0) die();
    int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd < 0 || dup2(null_fd, STDIN_FILENO) < 0 || dup2(null_fd, STDOUT_FILENO) < 0) die();
    close(null_fd);
    root_fd = open_beneath(AT_FDCWD, argv[1], 1);
    document_root = argv[1]; script_name = argv[3];
    if (asprintf(&script_path, "%s/%s", document_root, argv[2]) < 0) die();
    /* Trusted startup policy only. Both switches are required; no wire-provided paths. */
    for (int i = 5; i < argc; i++) {
        if (!strncmp(argv[i], "--spool-body-bytes=", 19)) {
            if (transfer_limit) die();
            const char *p = argv[i] + 19;
            if (!*p) die();
            unsigned value = 0;
            for (; *p; p++) {
                if (*p < '0' || *p > '9' || value > TRANSFER_MAX / 10) die();
                value = value * 10 + (unsigned)(*p - '0');
                if (value > TRANSFER_MAX) die();
            }
            if (value <= BODY_MAX) die();
            transfer_limit = value;
        } else if (!strncmp(argv[i], "--spool-directory=", 18)) {
            if (spool_fd != -1 || argv[i][18] != '/') die();
            spool_fd = open_beneath(AT_FDCWD, argv[i] + 18, 1);
            struct stat st;
            if (fstat(spool_fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077)) die();
        } else if (!strncmp(argv[i], "--upload-tmp-dir=", 17)) {
            if (upload_tmp_dir || argv[i][17] != '/' || strlen(argv[i] + 17) > 4096 ||
                strpbrk(argv[i] + 17, "\"\\\r\n")) die();
            int dir_fd = open_beneath(AT_FDCWD, argv[i] + 17, 1);
            struct stat st;
            if (fstat(dir_fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077)) die();
            close(dir_fd);
            upload_tmp_dir = argv[i] + 17;
        }
    }
    if (!!transfer_limit != (spool_fd != -1)) die();
    char *ini = NULL;
    if (asprintf(&ini,
        "html_errors=0\ndisplay_errors=0\nlog_errors=0\nexpose_php=0\n"
        "memory_limit=128M\nmax_execution_time=0\nmax_input_time=-1\n"
        "register_argc_argv=0\nvariables_order=GPCS\nenable_dl=0\n"
        "allow_url_include=0\nopcache.jit=disable\nopcache.jit_buffer_size=0\n"
        "output_buffering=0\nimplicit_flush=0\npost_max_size=%u\nupload_max_filesize=%u\n"
        "session.save_path=\"%s\"\nupload_tmp_dir=\"%s\"\n",
        transfer_limit ? transfer_limit : BODY_MAX,
        transfer_limit ? transfer_limit : BODY_MAX,
        argv[4], upload_tmp_dir ? upload_tmp_dir : argv[4]) < 0) die();
    int extension_fds[16];
    size_t extension_count = 0;
    for (int i = 5; i < argc; i++) {
        if (!strncmp(argv[i], "--spool-body-bytes=", 19) ||
            !strncmp(argv[i], "--spool-directory=", 18) ||
            !strncmp(argv[i], "--upload-tmp-dir=", 17)) continue;
        if (!strcmp(argv[i], "--path-info")) {
            if (path_info_enabled) die();
            path_info_enabled = 1;
            validate_script_name();
            continue;
        }
        if (extension_count == 16) die();
        if (argv[i][0] != '/' || strlen(argv[i]) > 4096) die();
        int fd = open_beneath(AT_FDCWD, argv[i], 0);
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 0022) ||
            (st.st_uid != 0 && st.st_uid != geteuid())) die();
        extension_fds[extension_count++] = fd;
        char *combined = NULL;
        /* Pin the inspected inode through PHP's native loader, never put a
         * pathname supplied by the frontend or application into PHP INI. */
        if (asprintf(&combined, "%sextension=\"/proc/self/fd/%d\"\n", ini, fd) < 0) die();
        free(ini); ini = combined;
    }
#ifdef ZTS
    if (!php_tsrm_startup()) die();
#endif
    zend_signal_startup();
    sapi_startup(&module);
    module.ini_entries = ini;
    if (module.startup(&module) != SUCCESS) die();
    for (size_t i = 0; i < extension_count; i++) close(extension_fds[i]);
    /* Worker-pipe ABI 1, distinct from ZPH2 frontend request framing. */
    write_all(transfer_limit ? "ZPW3RDY\0" : "ZPW1RDY\0", 8);
    while (read_request()) {
        if (clearenv() || fchdir(root_fd) || !setlocale(LC_ALL, "C")) die();
        umask(0077);
        /* A retained root and atomic regular-file open select the executed descriptor. */
        int fd = open_beneath(root_fd, argv[2], 0);
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode)) die();
        script_file = fdopen(fd, "rb");
        if (!script_file) die();
        SG(server_context) = (void *)1;
        SG(options) |= SAPI_OPTION_NO_CHDIR;
        SG(sapi_headers).http_response_code = 200;
        SG(request_info).request_method = fields[0];
        SG(request_info).request_uri = fields[1];
        SG(request_info).query_string = query;
        SG(request_info).content_type = fields[2];
        SG(request_info).content_length = (zend_long)request_length;
        SG(request_info).path_translated = script_path;
        SG(request_info).proto_num = !strcmp(fields[6], "HTTP/1.0") ? 1000 : !strcmp(fields[6], "HTTP/2.0") ? 2000 : 1001;
        SG(request_info).headers_only = !strcmp(fields[0], "HEAD");
        SG(rfc1867_uploaded_files) = NULL;
        aborting = 0;
        cleaning_up = 0;
        request_started = 0;
        request_shutting_down = 0;
        script_handle_init = 0;
        struct itimerval cpu_limit = {{0, 0}, {30, 0}};
        struct itimerval cpu_clear = {{0, 0}, {0, 0}};
        signal(SIGPROF, SIG_DFL);
        if (setitimer(ITIMER_PROF, &cpu_limit, NULL) != 0) die();
        zend_first_try {
            php_handle_auth_data(*fields[12] ? fields[12] : NULL);
            request_started = 1;
            if (php_request_startup() != SUCCESS) {
                /* CVE-2024-8928 defense: always run request shutdown when startup fails
                 * partway so multipart upload temporary files are unlinked before exit. */
                aborting = 1;
                request_shutting_down = 1;
                fclose(script_file);
                script_file = NULL;
                php_request_shutdown(NULL);
                request_started = 0;
                die();
            }
            zend_stream_init_fp(&script_handle, script_file, script_path);
            script_file = NULL;
            script_handle_init = 1;
            php_execute_script(&script_handle);
            zend_destroy_file_handle(&script_handle);
            script_handle_init = 0;
            request_shutting_down = 1;
            php_request_shutdown(NULL);
            request_started = 0;
        } zend_catch {
            aborting = 1;
            if (script_file) {
                fclose(script_file);
                script_file = NULL;
            }
            if (script_handle_init) {
                zend_destroy_file_handle(&script_handle);
                script_handle_init = 0;
            }
            if (request_started && !request_shutting_down) {
                request_shutting_down = 1;
                php_request_shutdown(NULL);
                request_started = 0;
            }
            die();
        } zend_end_try();
        if (setitimer(ITIMER_PROF, &cpu_clear, NULL) != 0) die();
        if (!headers_length) die();
        unsigned char frame[16] = {'Z','P','H','2',2,0,0,0};
        if (transfer_limit) frame[3] = '3';
        frame[6] = (unsigned char)(response_status >> 8); frame[7] = (unsigned char)response_status;
        put32(frame + 8, (uint32_t)headers_length); put32(frame + 12, (uint32_t)response_length);
        write_all(frame, sizeof(frame)); write_all(response_headers, headers_length);
        if (transfer_limit) {
            if (lseek(response_fd, 0, SEEK_SET) != 0) die();
            unsigned char chunk[65536];
            for (size_t remaining = response_length; remaining; ) {
                size_t n = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
                ssize_t got = read(response_fd, chunk, n);
                if (got < 0 && errno == EINTR) continue;
                if (got <= 0 || (size_t)got > n) die();
                write_all(chunk, (size_t)got); remaining -= (size_t)got;
            }
            if (close(request_fd) || close(response_fd)) die();
            request_fd = response_fd = -1;
        } else write_all(response_body, response_length);
        for (size_t i = 0; i < 13 + 2*header_count; i++) { free(fields[i]); fields[i] = NULL; }
        free(query); query = NULL;
        free(request_body); request_body = NULL;
        memset(&SG(request_info), 0, sizeof(SG(request_info)));
        SG(server_context) = NULL;
        /* Supervisor retains worker disk reservations until physical close and cleanup. */
        if (transfer_limit) write_all("ZPW3END\0", 8);
    }
    php_module_shutdown(); sapi_shutdown();
#ifdef ZTS
    tsrm_shutdown();
#endif
    free(script_path); free(ini);
    close(root_fd); close(input_fd); close(output_fd);
    if (spool_fd != -1) close(spool_fd);
    return 0;
}
