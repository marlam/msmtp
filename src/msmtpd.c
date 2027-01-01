/*
 * msmtpd.c
 *
 * This file is part of msmtp, an SMTP client.
 *
 * Copyright (C) 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025, 2026, 2027
 * Martin Lambers <marlam@marlam.de>
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <stdatomic.h>
_Static_assert(ATOMIC_INT_LOCK_FREE == 2);
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netdb.h>
#include <sys/wait.h>
#include <time.h>
#include <syslog.h>
#include <sysexits.h>
#include <getopt.h>
extern char *optarg;
extern int optind;

#include "base64.h"
#include "password.h"
#include "eval.h"
#include "net.h"
#include "tools.h"
#include "xalloc.h"

#if HAVE_TLS
# include "mtls.h"
#endif


/* Built-in defaults */
static const char* DEFAULT_HOSTNAME = "localhost";
static const char* DEFAULT_INTERFACE = "127.0.0.1";
static const int DEFAULT_PORT = 25;
static const char* DEFAULT_COMMAND = BINDIR "/msmtp -f %F --";
static const long long DEFAULT_MAX_MAILSIZE = 8 * 1024 * 1024;
static const int DEFAULT_MAX_SESSIONS = 16;
static const int SOCKET_TIMEOUT_SECONDS = 60;
static const int AUTH_DELAY_SECONDS = 1;
static const int AUTH_DELAY_EXPIRATION_SECONDS = 60;
static const size_t MAX_CMD_LEN = 49152;
#define SMTP_BUFSIZE 1024 /* must be at least 512 according to RFC2821 */

/* Logging */

typedef enum {
    log_info = 0,
    log_error = 1,
    log_nothing = 2
} log_level_t;

typedef struct {
    FILE* file; /* if NULL then use syslog */
    log_level_t level;
} log_t;

void log_open(int log_to_syslog, const char* log_file_name, log_t* log)
{
    log->file = NULL;
    log->level = log_info; /* default currently hard-coded */
    int log_file_open_failure = 0;
    if (log_file_name) {
        log->file = fopen(log_file_name, "a");
        if (!log->file) {
            log_file_open_failure = 1;
            log_to_syslog = 1;
        } else {
            setlinebuf(log->file);
        }
    }
    if (log_to_syslog) {
        openlog("msmtpd", LOG_PID, LOG_MAIL);
        if (log_file_open_failure)
            syslog(LOG_ERR, "cannot open log file, using syslog instead");
    }
    if (!log_file_name && !log_to_syslog) {
        log->level = log_nothing;
    }
}

void log_close(log_t* log)
{
    if (log->level < log_nothing) {
        if (log->file)
            fclose(log->file);
        else
            closelog();
    }
}

void
#ifdef __GNUC__
__attribute__ ((format (printf, 3, 4)))
#endif
log_msg(log_t* log,
        log_level_t msg_level,
        const char* msg_format, ...)
{
    if (msg_level >= log->level) {
        if (log->file) {
            long long pid = getpid();
            time_t t = time(NULL);
            struct tm* tm = localtime(&t);
            char msgbuf[1024];
            int len = strftime(msgbuf, sizeof(msgbuf), "%F %T", tm);
            len += snprintf(msgbuf + len, sizeof(msgbuf) - len, " msmtpd[%lld] %s: ",
                    pid, msg_level >= log_error ? "error" : "info");
            va_list args;
            va_start(args, msg_format);
            len += vsnprintf(msgbuf + len, sizeof(msgbuf) - len, msg_format, args);
            va_end(args);
            if (len < (int)sizeof(msgbuf) - 2) {
                msgbuf[len] = '\n';
                msgbuf[len + 1] = '\0';
            } else {
                msgbuf[sizeof(msgbuf) - 2] = '\n';
                msgbuf[sizeof(msgbuf) - 1] = '\0';
            }
            fputs(msgbuf, log->file);
        } else {
            int priority = (msg_level >= log_error ? LOG_ERR : LOG_INFO);
            va_list args;
            va_start(args, msg_format);
            vsyslog(priority, msg_format, args);
            va_end(args);
        }
    }
}

/* Sanitize a name that came from an EHLO command (client-controlled) or
 * from getnameinfo() (DNS-controlled). Only [a-zA-Z0-9] and .:- are allowed,
 * and optionally enclosing '[' ']' (only at beginning and end, and only
 * together). If the input name does not match these criteria, it will be replaced
 * with the string "invalid".
 * The result is never an empty string, and never just "[]", so that even
 * after stripping enclosing '[' ']' the length is > 0. */

void sanitize_name(char* name /* must be long enough to hold the string "invalid" */)
{
    size_t i;
    for (i = 0; name[i]; i++) {
        if (!((i == 0 && name[i] == '[') || (name[i + 1] == '\0' && name[i] == ']')
                    || (name[i] >= 'a' && name[i] <= 'z')
                    || (name[i] >= 'A' && name[i] <= 'Z')
                    || (name[i] >= '0' && name[i] <= '9')
                    || (name[i] == '.' || name[i] == ':' || name[i] == '-'))) {
            goto invalid;
        }
    }
    /* if '[' appears at the start, ']' must appear at the end (and vice versa) */
    if ((i > 0 && name[0] == '[') != (i > 0 && name[i - 1] == ']')) {
        goto invalid;
    }
    /* enforce length > 0 */
    if (i == 0 || (strcmp(name, "[]") == 0)) {
        goto invalid;
    }
    return;
invalid:
    strcpy(name, "invalid");
    return;
}

/* Get the remote IP address. Result may be "unknown" but only if inetd mode is
 * used on something that is not a socket. */

void get_remote_ip(const struct sockaddr_storage* addr, socklen_t addr_len,
        char* remote_ip /* must have size INET6_ADDRSTRLEN */)
{
    if (addr_len == 0) {
        strcpy(remote_ip, "unknown");
        return;
    }
    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6* addr6 = (struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            struct in_addr ipv4_addr;
            memcpy(&ipv4_addr, &addr6->sin6_addr.s6_addr[12], sizeof(ipv4_addr));
            inet_ntop(AF_INET, &ipv4_addr, remote_ip, INET6_ADDRSTRLEN);
        } else {
            inet_ntop(AF_INET6, &addr6->sin6_addr, remote_ip, INET6_ADDRSTRLEN);
        }
    } else {
        inet_ntop(AF_INET, &(((struct sockaddr_in*)addr)->sin_addr), remote_ip, INET6_ADDRSTRLEN);
    }
}

/* Get the remote name. Result may be empty (if no name can be determined) or
 * "invalid" (if a name is determined but contains unsafe characters) */

void get_remote_name(const struct sockaddr_storage* addr, socklen_t addr_len,
        char* remote_name /* must have size NI_MAXHOST */)
{
    int err;
    if (addr_len == 0 || (err = getnameinfo((struct sockaddr*)addr, addr_len,
                remote_name, NI_MAXHOST, NULL, 0, NI_NAMEREQD)) != 0) {
        remote_name[0] = '\0';
        return;
    }
    sanitize_name(remote_name);
}

/* Read a mail address enclosed in < and > */

int get_addr(const char* inbuf, char* outbuf, int allow_empty, size_t* addrlen, const char** next_token_start)
{
    char* p;

    /* Skip spaces */
    while (*inbuf == ' ')
        inbuf++;
    /* Copy content between '<' and '>' */
    if (inbuf[0] != '<')
        return 1;
    const char* closing_angle_bracket = strchr(inbuf + 1, '>');
    if (!closing_angle_bracket)
        return 1;
    size_t len = closing_angle_bracket - inbuf - 1;
    memcpy(outbuf, inbuf + 1, len);
    outbuf[len] = '\0';
    /* Check if characters are valid */
    for (p = outbuf; *p; p++) {
        if ((*p >= 'a' && *p <= 'z')
                || (*p >= 'A' && *p <= 'Z')
                || (*p >= '0' && *p <= '9')
                || (p > outbuf && *p == '-') /* must not start with hyphen */
                || *p == '.' || *p == '@' || *p == '_'
                || *p == '+' || *p == '/'
                || *p == '=') {
            /* Character allowed. Note that this set is very restrictive;
             * more characters might be added to the whitelist if the need
             * arises. But beware: mail addresses will be part of the
             * mail pipe command line and therefore will be passed to a shell. */
            continue;
        } else {
            /* Invalid character */
            return 1;
        }
    }
    /* Check for special case of zero length */
    if (outbuf[0] == '\0') {
        if (allow_empty) {
            strcpy(outbuf, "MAILER-DAEMON");
            len = 13;
        } else {
            return 1;
        }
    }
    /* Store length */
    *addrlen = len;
    if (next_token_start) {
        *next_token_start = closing_angle_bracket + 1;
    } else if (closing_angle_bracket[1] != '\0') {
        /* trailing garbage */
        return 1;
    }
    return 0;
}

/* Read a SIZE= specifier */

int get_declared_mailsize(const char* inbuf, long long* declared_mailsize)
{
    if (*inbuf != ' ')
        return 1;
    while (*inbuf == ' ')
        inbuf++;
    if (strncasecmp(inbuf, "SIZE=", 5) == 0 && (inbuf[5] >= '0' && inbuf[5] <= '9')) {
        char* p = NULL;
        errno = 0;
        *declared_mailsize = strtoll(inbuf + 5, &p, 10);
        if (errno == ERANGE || *p != '\0')
            return 1;
    } else {
        return 1;
    }
    return 0;
}

/* Expand command template
 *
 * Expands a command template string by replacing patterns with values.
 * Supported patterns:
 *   %% -> literal %
 *   %F -> envelope-from address
 *   %M -> temporary file name (space is reserved, filled later)
 *   %I -> remote IP address
 *   %N -> remote host name (may be empty)
 *   %S -> mail size (space is reserved, filled later)
 *   %E -> EHLO name (IP-literal brackets [ and ] are stripped for shell safety)
 * Unknown %X patterns are passed through literally.
 *
 * Returns the expanded string (to be freed with free()), or NULL on error.
 * If late is not NULL, it is filled with late-binding information.
 */
char* expand_command_template(const char* command,
        /* %F */
        const char* envfrom_addr,
        size_t envfrom_addr_len,
        /* %I */
        const char* remote_ip,
        /* %N */
        const char* remote_name,
        /* %E */
        const char* ehlo_name,
        /* %M */
        size_t mailfile_template_len,
        /* %S */
        size_t mailsize_template_len,
        /* information to fill in %M later */
        int* mailname_in_cmd,
        size_t* mailname_offset_in_cmd,
        /* information to fill in %S later */
        int* mailsize_in_cmd,
        size_t* mailsize_offset_in_cmd,
        /* length of resulting command string */
        size_t* cmd_length)
{
    *mailname_in_cmd = 0;
    *mailsize_in_cmd = 0;
    *cmd_length = 0;
    size_t ehlo_len = 0;
    size_t remote_ip_len = 0;
    size_t remote_name_len = 0;

    /* First pass: calculate the required size */
    size_t total = 0;
    for (size_t i = 0; command[i]; ) {
        if (command[i] == '%' && command[i + 1] != '\0') {
            switch (command[i + 1]) {
            case '%':
                total++;
                i += 2;
                break;
            case 'F':
                total += envfrom_addr_len;
                i += 2;
                break;
            case 'M':
                total += mailfile_template_len;
                i += 2;
                break;
            case 'I':
                remote_ip_len = strlen(remote_ip);
                total += remote_ip_len;
                i += 2;
                break;
            case 'N':
                remote_name_len = strlen(remote_name);
                total += remote_name_len;
                i += 2;
                break;
            case 'S':
                total += mailsize_template_len;
                i += 2;
                break;
            case 'E':
                ehlo_len = strlen(ehlo_name);
                total += ehlo_len;
                if (ehlo_len >= 2 && ehlo_name[0] == '[' && ehlo_name[ehlo_len - 1] == ']')
                    total -= 2;
                i += 2;
                break;
            default:
                total += 2;
                i += 2;
                break;
            }
        } else {
            total++;
            i++;
        }
    }

    /* Allocate */
    char *cmd = malloc(total + 1);
    if (!cmd) {
        return NULL;
    }

    /* Second pass: fill in the string */
    size_t cmd_index = 0;
    for (size_t i = 0; command[i]; ) {
        if (command[i] == '%' && command[i + 1] != '\0') {
            switch (command[i + 1]) {
            case '%':
                cmd[cmd_index++] = '%';
                i += 2;
                break;
            case 'F':
                memcpy(cmd + cmd_index, envfrom_addr, envfrom_addr_len);
                cmd_index += envfrom_addr_len;
                i += 2;
                break;
            case 'M':
                *mailname_in_cmd = 1;
                *mailname_offset_in_cmd = cmd_index;
                /* Fill reserved space with ' ' */
                memset(cmd + cmd_index, ' ', mailfile_template_len);
                cmd_index += mailfile_template_len;
                i += 2;
                break;
            case 'I':
                memcpy(cmd + cmd_index, remote_ip, remote_ip_len);
                cmd_index += remote_ip_len;
                i += 2;
                break;
            case 'N':
                memcpy(cmd + cmd_index, remote_name, remote_name_len);
                cmd_index += remote_name_len;
                i += 2;
                break;
            case 'S':
                *mailsize_in_cmd = 1;
                *mailsize_offset_in_cmd = cmd_index;
                /* Fill reserved space with ' ' */
                memset(cmd + cmd_index, ' ', mailsize_template_len);
                cmd_index += mailsize_template_len;
                i += 2;
                break;
            case 'E':
                /* Strip shell-unsafe IP-literal brackets [xxx] */
                if (ehlo_len >= 2 && ehlo_name[0] == '[' && ehlo_name[ehlo_len - 1] == ']') {
                    memcpy(cmd + cmd_index, ehlo_name + 1, ehlo_len - 2);
                    cmd_index += ehlo_len - 2;
                } else {
                    memcpy(cmd + cmd_index, ehlo_name, ehlo_len);
                    cmd_index += ehlo_len;
                }
                i += 2;
                break;
            default:
                cmd[cmd_index++] = command[i++];
                cmd[cmd_index++] = command[i++];
                break;
            }
        } else {
            cmd[cmd_index++] = command[i++];
        }
    }
    cmd[cmd_index] = '\0';
    *cmd_length = cmd_index;
    return cmd;
}

/* Read SMTP command from client */

typedef struct {
    log_t log;
    const char* hostname;
    int fd_in;
    int fd_out;
    char remote_ip[INET6_ADDRSTRLEN];
    char remote_name[NI_MAXHOST];
#ifdef HAVE_TLS
    mtls_t mtls;
#endif /* HAVE_TLS */
    char* tls_description;
    char buffer[SMTP_BUFSIZE];
    readbuf_t readbuf;
} smtp_session_t;

void smtp_session_init(smtp_session_t* session,
        int log_to_syslog, const char* log_file,
        const char* hostname,
        int fd_in, int fd_out,
        struct sockaddr_storage* addr, socklen_t addr_len)
{
    log_open(log_to_syslog, log_file, &session->log);
    session->hostname = hostname;
    session->fd_in = fd_in;
    session->fd_out = fd_out;
    get_remote_ip(addr, addr_len, session->remote_ip);
    get_remote_name(addr, addr_len, session->remote_name);
#ifdef HAVE_TLS
    mtls_clear(&session->mtls);
#endif
    session->tls_description = NULL;
    readbuf_init(&session->readbuf);
}

void smtp_session_close(smtp_session_t* session)
{
#ifdef HAVE_TLS
    mtls_close(&session->mtls);
#endif
    free(session->tls_description);
    log_close(&session->log);
}

int smtp_gets(smtp_session_t* session, size_t* len)
{
    char* errstr = NULL;
    int e = 0;

#ifdef HAVE_TLS
    if (mtls_is_active(&session->mtls)) {
        e = (mtls_gets(&session->mtls, &(session->readbuf),
                    session->buffer, sizeof(session->buffer),
                    len, &errstr) != TLS_EOK);
    } else {
#endif /* HAVE_TLS */
        e = (net_gets(session->fd_in, &(session->readbuf),
                    session->buffer, sizeof(session->buffer),
                    len, &errstr) != NET_EOK);
#ifdef HAVE_TLS
    }
#endif /* HAVE_TLS */
    if (e) {
        *len = 0;
        log_msg(&session->log, log_error, "input error: %s", errstr);
        free(errstr);
        return 1;
    }
    return 0;
}

int smtp_read_line(smtp_session_t* session)
{
    size_t l;
    if (smtp_gets(session, &l) != 0) {
        return 1;
    }
    if (l < 1) {
        log_msg(&session->log, log_error, "client did not send a command");
        return 1;
    } else if (session->buffer[l - 1] != '\n') {
        if (l == sizeof(session->buffer) - 1)
            log_msg(&session->log, log_error, "client sent invalid command (too long)");
        else
            log_msg(&session->log, log_error, "client sent incomplete command");
        return 1;
    }
    session->buffer[l - 1] = '\0';
    if (l >= 2 && session->buffer[l - 2] == '\r') {
        session->buffer[l - 2] = '\0';
    }
    return 0;
}

#ifdef __GNUC__
int smtp_write_line(smtp_session_t* session, const char *format, ...)
    __attribute__ ((format (printf, 2, 3)));
#endif

int smtp_write_line(smtp_session_t* session, const char *format, ...)
{
    char line[SMTP_BUFSIZE];
    int count;
    va_list args;

    va_start(args, format);
    count = vsnprintf(line, sizeof(line) - 2, format, args);
    va_end(args);
    if (count < 0 || count >= (int)sizeof(line) - 2) {
        log_msg(&session->log, log_error, "cannot send SMTP line");
        return 1;
    }
    line[count++] = '\r';
    line[count++] = '\n';
    line[count] = '\0';

    char* errstr = NULL;
    int e = 0;
#ifdef HAVE_TLS
    if (mtls_is_active(&session->mtls)) {
        e = (mtls_puts(&session->mtls, line, count, &errstr) != TLS_EOK);
    } else {
#endif /* HAVE_TLS */
        e = (net_puts(session->fd_out, line, count, &errstr) != NET_EOK);
#ifdef HAVE_TLS
    }
#endif /* HAVE_TLS */
    if (e != 0) {
        log_msg(&session->log, log_error, "output error: %s", errstr);
        free(errstr);
    }
    return e;
}

/* Pipe a mail into a file */

int smtp_pipe(smtp_session_t* session, FILE* f, long long max_mailsize)
{
    int line_starts;
    int line_continues;
    int error;
    size_t len;
    char *p;
    long long mailsize;
    int mail_too_large;

    mailsize = 0;
    mail_too_large = 0;
    line_continues = 0;
    error = 0;
    for (;;) {
        line_starts = !line_continues;
        if (smtp_gets(session, &len) != 0) {
            return 1;
        }
        if (len == 0) {
            log_msg(&session->log, log_error, "smtp_pipe() cannot read mail: premature EOF");
            return 1;
        }
        if (session->buffer[len - 1] == '\n') {
            /* first case: we have a line end */
            session->buffer[--len] = '\0';
            if (len > 0 && session->buffer[len - 1] == '\r')
                session->buffer[--len] = '\0';
            line_continues = 0;
        } else if (len == sizeof(session->buffer) - 1) {
            /* second case: the line continues */
            if (session->buffer[len - 1] == '\r') {
                /* We have CRLF that is divided by the buffer boundary. Since CR
                 * may not appear alone in a mail according to RFC2822, we
                 * know that the next buffer will be "\n\0", so it's safe to
                 * just delete the CR. */
                session->buffer[--len] = '\0';
            }
            line_continues = 1;
        } else {
            /* third case: this is the last line, and it lacks a newline
             * character */
            line_continues = 0;
        }
        p = session->buffer;
        if (line_starts && session->buffer[0] == '.') {
            if (session->buffer[1] == '\0') {
                /* end of mail */
                break;
            } else {
                /* remove leading dot */
                p = session->buffer + 1;
                len--;
            }
        }
        if (!mail_too_large) {
            mailsize += len + (line_continues ? 0 : 2 /* CRLF */);
            if (mailsize > max_mailsize)
                mail_too_large = 1;
        }
        if (!mail_too_large) {
            if (fwrite(p, sizeof(char), len, f) != len) {
                error = 1;
                break;
            }
            if (!line_continues && fputc('\n', f) == EOF) {
                error = 1;
                break;
            }
        }
    }
    if (!error) {
        if (fflush(f) != 0 || ferror(f))
            error = 1;
    }
    if (error) {
        log_msg(&session->log, log_error, "smtp_pipe() cannot write mail: output error");
    } else if (mail_too_large) {
        log_msg(&session->log, log_error, "mail is larger than %lld bytes", max_mailsize);
        error = 2;
    }
    return error;
}

/* Copy data from one FILE to another */

int copy_data(smtp_session_t* session, FILE* dst, FILE* src, off_t count)
{
    char buf[8192];
    while (count > 0) {
        int fread_errno = 0;
        size_t chunk = (count > (off_t)sizeof(buf)) ? sizeof(buf) : (size_t)count;
        size_t n = fread(buf, 1, chunk, src);
        if (n < chunk) {
            /* we know this is not eof, so it is an error; preserve errno
             * for later error reporting so that we can first write what we have */
            fread_errno = errno;
        }
        if (n > 0) {
            if (fwrite(buf, 1, n, dst) != n) {
                log_msg(&session->log, log_error, "copy_data(): output error: %s", strerror(errno));
                return 1;
            }
            count -= n;
        }
        if (n < chunk) {
            log_msg(&session->log, log_error, "copy_data(): input error: %s", strerror(fread_errno));
            return 1;
        }
    }
    if (fflush(dst) != 0 || ferror(dst)) {
        log_msg(&session->log, log_error, "copy_data(): output error: %s", strerror(errno));
        return 1;
    }
    return 0;
}

/* SMTP session with input and output from FILE descriptors.
 * Mails are piped to the given command, with patterns expanded
 * via expand_command_template().
 * All recipient addresses are appended as additional arguments.
 *
 * Return value:
 * 0 if the session ended normally / successfully
 * 1 if the session had errors and/or was aborted
 * 2 same as 1 and the session had authentication failures
 * */

int msmtpd_session(smtp_session_t* session,
        const char* tls_cert_file, const char* tls_key_file,
        const char* tls_priorities, int tls_starttls,
        const char* command, long long max_mailsize,
        const char* user, const char* password, int impose_auth_delay)
{
    int tls_active;
    char buf2[SMTP_BUFSIZE];
    int ehlo_not_helo;
    char ehlo_name[SMTP_BUFSIZE];
    size_t addrlen;

    tls_active = 0;
#if HAVE_TLS
    if (tls_cert_file) {
        char* errstr = NULL;
        log_msg(&session->log, log_info, "initializing TLS");
        if (mtls_init_server(&session->mtls, tls_cert_file, tls_key_file, tls_priorities, &errstr) != TLS_EOK) {
            log_msg(&session->log, log_error, "TLS initialization failed: %s", errstr);
            free(errstr);
            return 1;
        }
        if (!tls_starttls) {
            log_msg(&session->log, log_info, "starting TLS");
            if (mtls_start(&session->mtls, session->fd_in, session->fd_out, NULL, &session->tls_description, &errstr) != TLS_EOK) {
                log_msg(&session->log, log_error, "%s", errstr);
                free(errstr);
                return 1;
            }
            tls_active = 1;
            log_msg(&session->log, log_info, "TLS established: %s", session->tls_description);
        }
    }
#else
    (void)tls_cert_file;
    (void)tls_key_file;
    (void)tls_priorities;
    (void)tls_starttls;
#endif
    log_msg(&session->log, log_info, "starting SMTP session");
    if (smtp_write_line(session, "220 %s ESMTP msmtpd", session->hostname) != 0)
        return 1;
    /* expect EHLO or HELO first, and again in case of STARTTLS */
    if (smtp_read_line(session) != 0) {
        log_msg(&session->log, log_error, "client did not send initial command, session aborted");
        return 1;
    }
    for (;;) {
        if (strncasecmp(session->buffer, "EHLO ", 5) != 0 && strncasecmp(session->buffer, "HELO ", 5) != 0) {
            smtp_write_line(session, "500 Expected EHLO or HELO");
            log_msg(&session->log, log_error, "client did not send expected EHLO or HELO, session aborted");
            return 1;
        }
        ehlo_not_helo = (strncasecmp(session->buffer, "EHLO", 4) == 0);
        /* save EHLO name for the Received header, but sanitize it */
        strcpy(ehlo_name, session->buffer + 5);
        sanitize_name(ehlo_name);
        /* send EHLO/HELO response */
        if (ehlo_not_helo) {
            int advertise_starttls = 0;
            int advertise_auth_plain = 0;
            if (strncasecmp(session->buffer, "EHLO ", 5) == 0) {
                if (!tls_active && tls_cert_file && tls_starttls) {
                    advertise_starttls = 1;
                }
                if (user && (tls_active || !tls_cert_file)) {
                    advertise_auth_plain = 1;
                }
            }
            if (smtp_write_line(session, "250-%s", session->hostname) != 0)
                return 1;
            if (smtp_write_line(session, "250-SIZE %lld", max_mailsize) != 0)
                return 1;
            if (smtp_write_line(session, "250%cPIPELINING", (advertise_starttls || advertise_auth_plain) ? '-' : ' ') != 0)
                return 1;
            if (advertise_starttls) {
                if (smtp_write_line(session, "250%cSTARTTLS", advertise_auth_plain ? '-' : ' ') != 0)
                    return 1;
            }
            if (advertise_auth_plain) {
                if (smtp_write_line(session, "250 AUTH PLAIN") != 0)
                    return 1;
            }
        } else {
            /* always answer with a single-line response to HELO */
            if (smtp_write_line(session, "250 %s", session->hostname) != 0)
                return 1;
        }
        if (smtp_read_line(session) != 0) {
            log_msg(&session->log, log_error, "client did not send command after EHLO/HELO, session aborted");
            return 1;
        }
        if (tls_active || !tls_cert_file) {
            break;
        }
        if (!tls_active && tls_cert_file && tls_starttls && strcasecmp(session->buffer, "STARTTLS") == 0) {
            if (!readbuf_is_empty(&session->readbuf)) {
                log_msg(&session->log, log_error, "client tried to inject commands after STARTTLS; aborting session");
                smtp_write_line(session, "554 Error: pipelining not allowed");
                return 1;
            }
#if HAVE_TLS
            /* If any unsolicited data is still sitting in the socket, it will be
             * interpreted as part of the handshake, which will then fail. */
            if (smtp_write_line(session, "220 Ok") != 0)
                return 1;
            log_msg(&session->log, log_info, "starting TLS");
            char* errstr = NULL;
            if (mtls_start(&session->mtls, session->fd_in, session->fd_out, NULL, &session->tls_description, &errstr) != TLS_EOK) {
                log_msg(&session->log, log_error, "%s", errstr);
                free(errstr);
                return 1;
            }
            tls_active = 1;
            log_msg(&session->log, log_info, "TLS established: %s", session->tls_description);
            if (smtp_read_line(session) != 0) {
                log_msg(&session->log, log_error, "client did not send command after STARTTLS, session aborted");
                return 1;
            }
#else
            /* can never be reached, but just to make sure... */
            log_msg(&session->log, log_error, "internal error: TLS support unavailable");
            smtp_write_line(session, "554 Internal error");
            return 1;
#endif
        } else {
            break;
        }
    }

    /* allow unlimited NOOP or RSET before anything interesting happens */
    for (;;) {
        if (strcasecmp(session->buffer, "NOOP") == 0 || strcasecmp(session->buffer, "RSET") == 0) {
            if (smtp_write_line(session, "250 Ok") != 0)
                return 1;
            if (smtp_read_line(session) != 0) {
                log_msg(&session->log, log_error, "client did not send command after NOOP or RSET, session aborted");
                return 1;
            }
        } else {
            break;
        }
    }

    /* Authentication. If TLS is available, the client must send STARTTLS before AUTH. */
    if (user) {
        if (strcasecmp(session->buffer, "QUIT") == 0) {
            log_msg(&session->log, log_info, "client ended session");
            if (smtp_write_line(session, "221 Bye") != 0)
                return 1;
            return 0;
        }
        if (strncasecmp(session->buffer, "AUTH PLAIN", 10) != 0) {
            smtp_write_line(session, "530 Authentication required");
            log_msg(&session->log, log_info, "client did not authenticate, session aborted");
            return 1;
        }
        if (tls_cert_file && !tls_active) {
            smtp_write_line(session, "530 Must issue STARTTLS first");
            log_msg(&session->log, log_info, "client tried to authenticate without TLS, session aborted");
            return 1;
        }
        const char* b64 = NULL;
        if (session->buffer[10] == ' ') {
            b64 = session->buffer + 11;
        } else {
            if (smtp_write_line(session, "334 ") != 0)
                return 1;
            if (smtp_read_line(session) != 0) {
                log_msg(&session->log, log_error, "client did not send authentication information, session aborted");
                return 1;
            }
            b64 = session->buffer;
        }
        size_t buf2_len = SMTP_BUFSIZE;
        bool r = base64_decode_ctx(NULL, b64, strlen(b64), buf2, &buf2_len);
        int authenticated = 0;
        if (r) {
            size_t authzid_len = strnlen(buf2, buf2_len);
            if (buf2_len == authzid_len + 1 + strlen(user) + 1 + strlen(password)
                    && buf2[authzid_len] == '\0'
                    && strncmp(buf2 + authzid_len + 1, user, strlen(user)) == 0
                    && buf2[authzid_len + 1 + strlen(user)] == '\0'
                    && strncmp(buf2 + authzid_len + 1 + strlen(user) + 1, password, strlen(password)) == 0) {
                authenticated = 1;
            }
        }
        if (impose_auth_delay)
            sleep(AUTH_DELAY_SECONDS);
        if (!authenticated) {
            log_msg(&session->log, log_error, "authentication failed, session aborted");
            smtp_write_line(session, "421 Authentication failed, service not available");
            return 2;
        } else {
            log_msg(&session->log, log_info, "authenticated user %s", user);
            if (smtp_write_line(session, "235 Authentication successful") != 0)
                return 1;
        }
        if (smtp_read_line(session) != 0) {
            log_msg(&session->log, log_error, "client did not send command after authentication, session aborted");
            return 1;
        }
    }

    /* mail transactions */
    for (;;) {

        /* allow unlimited NOOP or RSET before the transaction;
         * note that we do not support either command within a transaction (for simplicity) */
        for (;;) {
            if (strcasecmp(session->buffer, "NOOP") == 0 || strcasecmp(session->buffer, "RSET") == 0) {
                if (smtp_write_line(session, "250 Ok") != 0)
                    return 1;
                if (smtp_read_line(session) != 0) {
                    log_msg(&session->log, log_error, "client did not send command after NOOP or RSET, session aborted");
                    return 1;
                }
            } else {
                break;
            }
        }

        if (strncasecmp(session->buffer, "MAIL FROM:", 10) != 0 && strcasecmp(session->buffer, "QUIT") != 0) {
            log_msg(&session->log, log_error, "client did not send MAIL FROM or QUIT, session aborted");
            smtp_write_line(session, "500 Expected MAIL FROM:<addr> or QUIT");
            return 1;
        }
        if (strcasecmp(session->buffer, "QUIT") == 0) {
            log_msg(&session->log, log_info, "client ended session");
            if (smtp_write_line(session, "221 Bye") != 0)
                return 1;
            return 0;
        }
        if (tls_cert_file && !tls_active) {
            smtp_write_line(session, "530 Must issue STARTTLS first");
            log_msg(&session->log, log_info, "client sent MAIL FROM without TLS, session aborted");
            return 1;
        }
        const char* next_token_start = NULL;
        if (get_addr(session->buffer + 10, buf2, 1, &addrlen, &next_token_start) != 0) {
            log_msg(&session->log, log_error, "invalid address in MAIL FROM, session aborted");
            smtp_write_line(session, "501 Invalid address");
            return 1;
        }
        if (*next_token_start) {
            long long declared_mailsize = 0;
            if (get_declared_mailsize(next_token_start, &declared_mailsize) != 0) {
                log_msg(&session->log, log_error, "invalid MAIL FROM parameter, session aborted");
                smtp_write_line(session, "501 Invalid MAIL FROM parameter");
                return 1;
            }
            if (declared_mailsize > max_mailsize) {
                log_msg(&session->log, log_error, "declared mail size exceeds maximum mail size");
                smtp_write_line(session, "552 Message exceeds maximum size");
                return 1;
            }
        }

        /* Build command from template */
        char mailfile_template[] = "/tmp/msmtpd-XXXXXX";
        size_t mailfile_template_len = strlen(mailfile_template);
        size_t mailsize_template_len = 24; /* enough space for any 64 bit off_t */
        int mailname_in_cmd = 0;
        size_t mailname_offset_in_cmd = 0;
        int mailsize_in_cmd = 0;
        size_t mailsize_offset_in_cmd = 0;
        size_t cmd_index = 0;
        char* cmd = expand_command_template(command,
                /* %F */ buf2, addrlen,
                /* %I */ session->remote_ip,
                /* %N */ session->remote_name,
                /* %E */ ehlo_name,
                /* %M */ mailfile_template_len,
                /* %S */ mailsize_template_len,
                /* to fill %M later */ &mailname_in_cmd, &mailname_offset_in_cmd,
                /* to fill %S later */ &mailsize_in_cmd, &mailsize_offset_in_cmd,
                &cmd_index);
        if (!cmd) {
            log_msg(&session->log, log_error, "%s, session aborted", strerror(ENOMEM));
            smtp_write_line(session, "554 %s", strerror(ENOMEM));
            return 1;
        }
        if (smtp_write_line(session, "250 Ok") != 0) {
            free(cmd);
            return 1;
        }

        int recipient_was_seen = 0;
        for (;;) {
            if (smtp_read_line(session) != 0) {
                log_msg(&session->log, log_error, "client did not send command, session aborted");
                free(cmd);
                return 1;
            }
            if (!recipient_was_seen) {
                if (strncasecmp(session->buffer, "RCPT TO:", 8) != 0) {
                    smtp_write_line(session, "500 Expected RCPT TO:<addr>");
                    log_msg(&session->log, log_error, "client did not send RCPT TO, session aborted");
                    free(cmd);
                    return 1;
                }
            } else {
                if (strncasecmp(session->buffer, "RCPT TO:", 8) != 0 && strcasecmp(session->buffer, "DATA") != 0) {
                    smtp_write_line(session, "500 Expected RCPT TO:<addr> or DATA");
                    log_msg(&session->log, log_error, "client did not send RCPT TO or DATA, session aborted");
                    free(cmd);
                    return 1;
                }
            }
            if (strcasecmp(session->buffer, "DATA") == 0) {
                break;
            } else {
                if (get_addr(session->buffer + 8, buf2, 0, &addrlen, NULL) != 0) {
                    smtp_write_line(session, "501 Invalid address");
                    log_msg(&session->log, log_error, "invalid address in RCPT TO, session aborted");
                    free(cmd);
                    return 1;
                }
                if (cmd_index + 1 + addrlen + 1 > MAX_CMD_LEN) {
                    smtp_write_line(session, "554 Too many recipients");
                    log_msg(&session->log, log_error, "too many recipients, session aborted");
                    free(cmd);
                    return 1;
                }
                char* tmpcmd = realloc(cmd, cmd_index + 1 + addrlen + 1);
                if (!tmpcmd) {
                    smtp_write_line(session, "554 %s", strerror(ENOMEM));
                    log_msg(&session->log, log_error, "%s, session aborted", strerror(ENOMEM));
                    free(cmd);
                    return 1;
                }
                cmd = tmpcmd;
                cmd[cmd_index++] = ' ';
                memcpy(cmd + cmd_index, buf2, addrlen);
                cmd_index += addrlen;
                cmd[cmd_index] = '\0';
                if (smtp_write_line(session, "250 Ok") != 0) {
                    free(cmd);
                    return 1;
                }
                recipient_was_seen = 1;
            }
        }

        /* buffer the whole mail into a temporary file before invoking the command */
        int tmpf_fd = mkstemp(mailfile_template);
        if (tmpf_fd < 0) {
            smtp_write_line(session, "554 Cannot receive mail");
            log_msg(&session->log, log_error, "cannot create temporary file (%s), session aborted", strerror(errno));
            free(cmd);
            return 1;
        }
        FILE* tmpf = fdopen(tmpf_fd, "r+");
        if (!tmpf) {
            smtp_write_line(session, "554 Cannot receive mail");
            log_msg(&session->log, log_error, "cannot open temporary file (%s), session aborted", strerror(errno));
            close(tmpf_fd);
            unlink(mailfile_template);
            free(cmd);
            return 1;
        }
        /* first add a Received: header */
        char rfc2822_timestamp[32];
        print_time_rfc2822(time(NULL), rfc2822_timestamp);
        fprintf(tmpf, "Received: from %s (", ehlo_name);
        if (session->remote_name[0])
            fprintf(tmpf, "%s ", session->remote_name);
        fprintf(tmpf, "[%s])\r\n", session->remote_ip);
        if (session->tls_description)
            fprintf(tmpf, "\t(using %s)\r\n", session->tls_description);
        fprintf(tmpf, "\tby %s (msmtpd) with %s;\r\n\t%s\r\n",
                session->hostname,
                (!ehlo_not_helo ? "SMTP"
                 : (session->tls_description && user) ? "ESMTPSA"
                 : (session->tls_description) ? "ESMTPS"
                 : (user) ? "ESMTPA"
                 : "ESMTP"),
                rfc2822_timestamp);
        /* then append the mail */
        if (smtp_write_line(session, "354 Send data") != 0) {
            fclose(tmpf);
            unlink(mailfile_template);
            free(cmd);
            return 1;
        }
        int pipe_error = smtp_pipe(session, tmpf, max_mailsize);
        if (pipe_error == 2) {
            smtp_write_line(session, "552 Message exceeds maximum size");
            log_msg(&session->log, log_error, "mail too large, will not be piped");
            fclose(tmpf);
            unlink(mailfile_template);
            free(cmd);
        } else if (pipe_error == 1) {
            smtp_write_line(session, "554 Cannot receive mail");
            log_msg(&session->log, log_error, "cannot write mail to temporary file, session aborted");
            fclose(tmpf);
            unlink(mailfile_template);
            free(cmd);
            return 1;
        } else {
            off_t mailsize = ftello(tmpf);
            if (mailsize < 0 || fseeko(tmpf, 0, SEEK_SET) != 0) {
                smtp_write_line(session, "554 Cannot receive mail");
                log_msg(&session->log, log_error, "cannot rewind temporary file, session aborted");
                fclose(tmpf);
                unlink(mailfile_template);
                free(cmd);
                return 1;
            }
            /* Fill in the last remaining pieces into cmd */
            if (mailname_in_cmd) {
                memcpy(cmd + mailname_offset_in_cmd, mailfile_template, strlen(mailfile_template));
            }
            if (mailsize_in_cmd) {
                char mailsize_str[mailsize_template_len + 1];
                int len = snprintf(mailsize_str, sizeof(mailsize_str), "%lld", (long long)mailsize);
                memcpy(cmd + mailsize_offset_in_cmd, mailsize_str, len);
            }
            /* send the mail in the temporary file to the command */
            log_msg(&session->log, log_info, "pipe command is %s", cmd);
            FILE* pipe = popen(cmd, "w");
            free(cmd);
            if (!pipe) {
                smtp_write_line(session, "554 Cannot start pipe command");
                log_msg(&session->log, log_error, "cannot start pipe command, session aborted");
                fclose(tmpf);
                unlink(mailfile_template);
                return 1;
            }
            int copy_error = 0;
            /* Only copy to the pipe command's stdin if we did not have %M in the command */
            if (!mailname_in_cmd) {
                if (copy_data(session, pipe, tmpf, mailsize) != 0) {
                    /* should never happen, and if it does we cannot do much:
                     * the pipe command might deliver an incomplete mail */
                    log_msg(&session->log, log_error, "mail piping incomplete; pipe command executed anyway");
                    copy_error = 1;
                }
            }
            int pipe_status = pclose(pipe);
            fclose(tmpf);
            unlink(mailfile_template);
            if (pipe_status == -1 || !WIFEXITED(pipe_status)) {
                smtp_write_line(session, "554 Pipe command failed to execute");
                log_msg(&session->log, log_error, "pipe command failed to execute, session aborted");
                return 1;
            } else if (WEXITSTATUS(pipe_status) != 0) {
                int return_code = 554; /* permanent error */
                switch (WEXITSTATUS(pipe_status)) {
                case EX_NOHOST:
                case EX_UNAVAILABLE:
                case EX_OSERR:
                case EX_TEMPFAIL:
                    return_code = 451; /* temporary error */
                    break;
                case EX_USAGE:
                case EX_DATAERR:
                case EX_NOINPUT:
                case EX_SOFTWARE:
                case EX_OSFILE:
                case EX_CANTCREAT:
                case EX_IOERR:
                case EX_PROTOCOL:
                case EX_NOPERM:
                case EX_CONFIG:
                default:
                    break;
                }
                smtp_write_line(session, "%d Pipe command reported error %d", return_code, WEXITSTATUS(pipe_status));
                log_msg(&session->log, log_error, "pipe command reported error %d, session aborted", WEXITSTATUS(pipe_status));
                return 1;
            }
            if (copy_error) {
                smtp_write_line(session, "554 Pipe command did not receive complete mail");
                log_msg(&session->log, log_error, "pipe command did not receive complete mail, session aborted");
                return 1;
            }
            if (smtp_write_line(session, "250 Ok, mail was piped") != 0)
                return 1;
            log_msg(&session->log, log_info, "mail was piped successfully");
        }
        if (smtp_read_line(session) != 0) {
            log_msg(&session->log, log_info, "client ended session without sending QUIT");
            break; /* ignore missing QUIT */
        }
    }
    return 0;
}

/* Manage the maximum number of concurrent sessions and impose a delay to
 * authentication requests after an authentication failure occured, to make
 * brute force attacks infeasible */

static time_t clock_monotonic_base;
volatile atomic_int active_sessions_count;
volatile atomic_int last_auth_failure_time;

void sigchld_action(int signum, siginfo_t* si, void* ucontext)
{
    (void)signum;   /* unused */
    (void)si;       /* unused */
    (void)ucontext; /* unused */
    int saved_errno = errno;
    int wstatus;
    while (waitpid(-1, &wstatus, WNOHANG) > 0) {
        int child_exit_status = -1;
        if (WIFEXITED(wstatus))
            child_exit_status = WEXITSTATUS(wstatus);
        if (child_exit_status >= 2) {
            struct timespec tp;
            clock_gettime(CLOCK_MONOTONIC, &tp);
            atomic_store_explicit(&last_auth_failure_time,
                    (int)(tp.tv_sec - clock_monotonic_base), memory_order_relaxed);
        }
        atomic_fetch_sub_explicit(&active_sessions_count, 1, memory_order_relaxed);
    }
    errno = saved_errno;
}

/* Parse the command line */

int get_longlong(const char* s, long long min, long long max, long long* value)
{
    long long x;
    char* p;
    errno = 0;
    x = strtoll(s, &p, 10);
    if (p == optarg || errno == ERANGE || x < min || x > max || *p != '\0') {
        return 1;
    }
    *value = x;
    return 0;
}

int parse_command_line(int argc, char* argv[],
        int* print_version, int* print_help,
        int* inetd,
        const char** interface, int* port,
        int* log_to_syslog, const char** log_file,
        const char** hostname,
        const char** command,
        long long* max_mailsize,
        int* max_sessions,
        char** user, char** password,
        const char** tls_cert_file, const char** tls_key_file,
        const char** tls_priorities,
        int* tls_starttls)
{
    enum {
        msmtpd_option_version,
        msmtpd_option_help,
        msmtpd_option_inetd,
        msmtpd_option_interface,
        msmtpd_option_port,
        msmtpd_option_log,
        msmtpd_option_hostname,
        msmtpd_option_command,
        msmtpd_option_max_mailsize,
        msmtpd_option_max_sessions,
        msmtpd_option_auth,
        msmtpd_option_tls_cert_file,
        msmtpd_option_tls_key_file,
        msmtpd_option_tls_priorities,
        msmtpd_option_tls_starttls
    };

    struct option options[] = {
        { "version", no_argument, 0, msmtpd_option_version },
        { "help", no_argument, 0, msmtpd_option_help },
        { "inetd", no_argument, 0, msmtpd_option_inetd },
        { "interface", required_argument, 0, msmtpd_option_interface },
        { "port", required_argument, 0, msmtpd_option_port },
        { "log", required_argument, 0, msmtpd_option_log },
        { "hostname", required_argument, 0, msmtpd_option_hostname },
        { "command", required_argument, 0, msmtpd_option_command },
        { "max-mailsize", required_argument, 0, msmtpd_option_max_mailsize },
        { "max-sessions", required_argument, 0, msmtpd_option_max_sessions },
        { "auth", required_argument, 0, msmtpd_option_auth },
        { "tls-cert-file", required_argument, 0, msmtpd_option_tls_cert_file },
        { "tls-key-file", required_argument, 0, msmtpd_option_tls_key_file },
        { "tls-priorities", required_argument, 0, msmtpd_option_tls_priorities },
        { "tls-starttls", no_argument, 0, msmtpd_option_tls_starttls },
        { 0, 0, 0, 0 }
    };

    long long tmpval;
    for (;;) {
        int option_index = -1;
        int c = getopt_long(argc, argv, "", options, &option_index);
        if (c == -1)
            break;
        if (optarg && optarg[0] == '\0') {
            fprintf(stderr, "%s: option '--%s' requires non-empty argument\n", argv[0],
                    options[option_index].name);
            return 1;
        }
        switch (c) {
        case msmtpd_option_version:
            *print_version = 1;
            break;
        case msmtpd_option_help:
            *print_help = 1;
            break;
        case msmtpd_option_inetd:
            *inetd = 1;
            break;
        case msmtpd_option_interface:
            *interface = optarg;
            break;
        case msmtpd_option_port:
            if (get_longlong(optarg, 1, 65535, &tmpval) != 0) {
                fprintf(stderr, "%s: invalid argument to option '--%s'\n", argv[0],
                        options[option_index].name);
                return 1;
            }
            *port = tmpval;
            break;
        case msmtpd_option_log:
            if (strcmp(optarg, "none") == 0) {
                *log_to_syslog = 0;
                *log_file = NULL;
            } else if (strcmp(optarg, "syslog") == 0) {
                *log_to_syslog = 1;
                *log_file = NULL;
            } else {
                *log_to_syslog = 0;
                *log_file = optarg;
            }
            break;
        case msmtpd_option_hostname:
            *hostname = optarg;
            break;
        case msmtpd_option_command:
            *command = optarg;
            break;
        case msmtpd_option_max_mailsize:
            if (get_longlong(optarg, 1, 1024 * 1024 * 1024, &tmpval) != 0) {
                fprintf(stderr, "%s: invalid argument to option '--%s'\n", argv[0],
                        options[option_index].name);
                return 1;
            }
            *max_mailsize = tmpval;
            break;
        case msmtpd_option_max_sessions:
            if (get_longlong(optarg, 1, 1024, &tmpval) != 0) {
                fprintf(stderr, "%s: invalid argument to option '--%s'\n", argv[0],
                        options[option_index].name);
                return 1;
            }
            *max_sessions = tmpval;
            break;
        case msmtpd_option_auth:
            {
                char* comma = strchr(optarg, ',');
                char* tmp_user = NULL;
                char* tmp_password = NULL;
                if (!comma) {
                    tmp_user = xstrdup(optarg);
                    tmp_password = password_get(*hostname, tmp_user, password_service_smtp, 0, 0);
                    if (!tmp_password) {
                        fprintf(stderr, "%s: cannot get password for (%s, smtp, %s)\n",
                                argv[0], *hostname, tmp_user);
                        free(tmp_user);
                        return 1;
                    }
                } else {
                    char* errstr = NULL;
                    tmp_user = xstrndup(optarg, comma - optarg);
                    tmp_password = NULL;
                    if (eval(comma + 1, &tmp_password, &errstr) != 0) {
                        fprintf(stderr, "%s: cannot get password: %s\n", argv[0], errstr);
                        free(tmp_user);
                        free(errstr);
                        return 1;
                    }
                }
                if (strlen(tmp_user) < 1 || strlen(tmp_password) < 1) {
                    fprintf(stderr, "%s: empty user and/or password\n", argv[0]);
                    free(tmp_user);
                    free(tmp_password);
                    return 1;
                }
                free(*user);
                *user = tmp_user;
                free(*password);
                *password = tmp_password;
            }
            break;
        case msmtpd_option_tls_cert_file:
            *tls_cert_file = optarg;
            break;
        case msmtpd_option_tls_key_file:
            *tls_key_file = optarg;
            break;
        case msmtpd_option_tls_priorities:
            *tls_priorities = optarg;
            break;
        case msmtpd_option_tls_starttls:
            *tls_starttls = 1;
            break;
        default:
            return 1;
            break;
        }
    }
    if (argc - optind > 0) {
        fprintf(stderr, "%s: too many arguments\n", argv[0]);
        return 1;
    }
    return 0;
}

int main(int argc, char* argv[])
{
    /* Exit status values according to LSB init script recommendations */
    const int exit_ok = 0;
    const int exit_not_running = 3;

    /* Configuration */
    int print_version = 0;
    int print_help = 0;
    int inetd = 0;
    const char* interface = DEFAULT_INTERFACE;
    int port = DEFAULT_PORT;
    int log_to_syslog = 0;
    const char* log_file = NULL;
    const char* hostname = DEFAULT_HOSTNAME;
    const char* command = DEFAULT_COMMAND;
    long long max_mailsize = DEFAULT_MAX_MAILSIZE;
    int max_sessions = DEFAULT_MAX_SESSIONS;
    char* user = NULL;
    char* password = NULL;
    const char* tls_cert_file = NULL;
    const char* tls_key_file = NULL;
    const char* tls_priorities = NULL;
    int tls_starttls = 0;

    /* Command line */
    if (parse_command_line(argc, argv,
                &print_version, &print_help,
                &inetd,
                &interface, &port,
                &log_to_syslog, &log_file,
                &hostname,
                &command,
                &max_mailsize,
                &max_sessions,
                &user, &password,
                &tls_cert_file, &tls_key_file,
                &tls_priorities,
                &tls_starttls) != 0) {
        return exit_not_running;
    }
    if (print_version) {
        printf("msmtpd version %s\n", VERSION);
        printf("Copyright (C) 2026 Martin Lambers.\n"
                "This is free software.  You may redistribute copies of it under the terms of\n"
                "the GNU General Public License <http://www.gnu.org/licenses/gpl.html>.\n"
                "There is NO WARRANTY, to the extent permitted by law.\n");
        return exit_ok;
    }
    if (print_help) {
        printf("Usage: msmtpd [option...]\n");
        printf("Options:\n");
        printf("  --version       print version\n");
        printf("  --help          print help\n");
        printf("  --inetd         start single SMTP session on stdin/stdout\n");
        printf("  --interface=ip  listen on ip instead of %s\n", DEFAULT_INTERFACE);
        printf("  --port=number   listen on port number instead of %d\n", DEFAULT_PORT);
        printf("  --log=none|syslog|FILE  do not log anything (default)\n");
        printf("                  or log to syslog or log to the given file\n");
        printf("  --hostname=name use this host name instead of %s\n", DEFAULT_HOSTNAME);
        printf("  --command=cmd   pipe mails to cmd instead of \"%s\"\n", DEFAULT_COMMAND);
        printf("                  Supported patterns in cmd:\n");
        printf("                  %%F: envelope-from address\n");
        printf("                  %%M: mail file name\n");
        printf("                  %%I: remote IP address (may be \"unknown\")\n");
        printf("                  %%N: remote host name (may be empty)\n");
        printf("                  %%S: mail size in bytes\n");
        printf("                  %%E: EHLO name (may be \"invalid\")\n");
        printf("                  %%%%: literal %%\n");
        printf("  --max-mailsize=BYTES    use this mail size limit instead of %lld\n", DEFAULT_MAX_MAILSIZE);
        printf("  --max-sessions=N        allow at most N active sessions instead of %d\n", DEFAULT_MAX_SESSIONS);
        printf("  --auth=user[,passwordeval] require authentication with this user name;\n");
        printf("                  the password will be retrieved from the given\n");
        printf("                  passwordeval command or, if none is given, from\n");
        printf("                  the key ring or, if that fails, from a prompt.\n");
        printf("  --tls-cert-file=FILE    TLS certificate in PEM format. Enables TLS.\n");
        printf("  --tls-key-file=FILE     TLS key in PEM format. Required for TLS.\n");
        printf("  --tls-priorities=STRING TLS priority string (optional).\n");
        printf("  --tls-starttls          TLS in STARTTLS mode instead of immediate mode.\n");
        return exit_ok;
    }
    if (tls_cert_file || tls_key_file || tls_priorities || tls_starttls) {
#if HAVE_TLS
        if (!tls_cert_file || !tls_key_file) {
            fprintf(stderr, "TLS requires both --tls-cert-file and --tls-key-file.\n");
            return exit_not_running;
        }
#else
        fprintf(stderr, "This version of msmtpd was built without TLS support.\n");
        return exit_not_running;
#endif
    }

    /* Initialize clock_monotonic_base for this process and all children.
     * By using a base value at program start, we can subtract that base value
     * from future values and receive a value that will not overflow a signed
     * integer. This allows us to use 32-bit atomic operations on last_auth_failure_time
     * since not all target platforms have 64-bit atomic operations. */
    {
        struct timespec tp;
        clock_gettime(CLOCK_MONOTONIC, &tp);
        clock_monotonic_base = tp.tv_sec;
    }

    /* Do it */
    int ret = exit_ok;
    signal(SIGPIPE, SIG_IGN); /* Do not terminate when piping fails; we want to handle that error */
    if (inetd) {
        /* Initialize session */
        smtp_session_t session;
        struct sockaddr_storage addr;
        socklen_t addr_len;
        if (getpeername(fileno(stdin), (struct sockaddr*)&addr, &addr_len) != 0)
            addr_len = 0;
        smtp_session_init(&session, log_to_syslog, log_file, hostname, fileno(stdin), fileno(stdout), &addr, addr_len);
        int impose_auth_delay = 1; /* since we cannot keep track of auth failures in inetd mode */
        ret = msmtpd_session(&session,
                tls_cert_file, tls_key_file, tls_priorities, tls_starttls,
                command, max_mailsize, user, password, impose_auth_delay);
        smtp_session_close(&session);
        /* We are no daemon, so we can just signal error with exit status 1 and success with 0 */
        ret = (ret == 0 ? 0 : 1);
    } else {
        struct sockaddr_storage interface_addr;
        socklen_t interface_addr_len;
        int listen_fd;
        int on = 1;

        /* Set interface */
        memset(&interface_addr, 0, sizeof(interface_addr));
        if (inet_pton(AF_INET6, interface, &((struct sockaddr_in6 *)&interface_addr)->sin6_addr) != 0) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&interface_addr;
            sa6->sin6_family = AF_INET6;
            sa6->sin6_port = htons(port);
            interface_addr_len = sizeof(struct sockaddr_in6);
        } else if (inet_pton(AF_INET, interface, &((struct sockaddr_in *)&interface_addr)->sin_addr) != 0) {
            struct sockaddr_in *sa4 = (struct sockaddr_in *)&interface_addr;
            sa4->sin_family = AF_INET;
            sa4->sin_port = htons(port);
            interface_addr_len = sizeof(struct sockaddr_in);
        } else {
            fprintf(stderr, "%s: invalid interface\n", argv[0]);
            ret = exit_not_running;
            goto exit;
        }

        /* Create and set up listening socket */
        listen_fd = socket(interface_addr.ss_family, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            fprintf(stderr, "%s: cannot create socket: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
            fprintf(stderr, "%s: cannot set socket option: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (bind(listen_fd, (struct sockaddr *)&interface_addr, interface_addr_len) < 0) {
            fprintf(stderr, "%s: cannot bind to %s:%d: %s\n", argv[0], interface, port, strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (listen(listen_fd, max_sessions + 8) < 0) {
            fprintf(stderr, "%s: cannot listen on socket: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }

        /* Set up signal handling, in part conforming to freedesktop.org modern daemon requirements */
        signal(SIGHUP, SIG_IGN); /* Reloading configuration does not make sense for us */
        signal(SIGTERM, SIG_DFL); /* We can be terminated as long as there is no running session */

        /* Set SIGCHLD signal handler to manage maximum number of active sessions and impose
         * authentication delays in case of authentication failures (to make brute force attacks unfeasible) */
        active_sessions_count = 0;
        last_auth_failure_time = -1; /* did not yet happen */
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_flags = SA_NOCLDSTOP | SA_SIGINFO | SA_RESTART; /* SA_RESTART: restart accept() after SIGCHLD */
        sa.sa_sigaction = sigchld_action;
        sigaction(SIGCHLD, &sa, NULL); /* cannot fail */

        /* Accept connection */
        for (;;) {
            while (atomic_load_explicit(&active_sessions_count, memory_order_relaxed) >= max_sessions) {
                sleep(1);
            }
            struct sockaddr_storage addr;
            socklen_t addr_len = sizeof(addr);
            int conn_fd = accept(listen_fd, (struct sockaddr *)&addr, &addr_len);
            if (conn_fd < 0) {
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                    /* resource exhaustion: wait a little before trying again */
                    sleep(1);
                }
                /* simply try again, until SIGTERM ends this process */
                continue;
            }
            net_set_io_timeout(conn_fd, SOCKET_TIMEOUT_SECONDS);
            atomic_fetch_add_explicit(&active_sessions_count, 1, memory_order_relaxed);
            pid_t pid = fork();
            if (pid == 0) {
                /* Child process */
                close(listen_fd);
                int impose_auth_delay = 0;
                if (atomic_load_explicit(&last_auth_failure_time, memory_order_relaxed) >= 0) {
                    struct timespec tp;
                    clock_gettime(CLOCK_MONOTONIC, &tp);
                    int seconds_since_last_auth_failure = (int)(tp.tv_sec - clock_monotonic_base)
                        - atomic_load_explicit(&last_auth_failure_time, memory_order_relaxed);
                    if (seconds_since_last_auth_failure <= AUTH_DELAY_EXPIRATION_SECONDS)
                        impose_auth_delay = 1;
                }
                signal(SIGTERM, SIG_IGN); /* A running session should not be terminated */
                signal(SIGCHLD, SIG_DFL); /* Make popen()/pclose() work again */
                smtp_session_t session;
                smtp_session_init(&session, log_to_syslog, log_file, hostname, conn_fd, conn_fd, &addr, addr_len);
                log_msg(&session.log, log_info, "connection from %s, active sessions %d (max %d), auth_delay=%s",
                        session.remote_ip, atomic_load_explicit(&active_sessions_count, memory_order_relaxed),
                        max_sessions, impose_auth_delay ? "yes" : "no");
                int ret = msmtpd_session(&session,
                        tls_cert_file, tls_key_file, tls_priorities, tls_starttls,
                        command, max_mailsize, user, password, impose_auth_delay);
                log_msg(&session.log, log_info, "closing connection");
                smtp_session_close(&session);
                close(conn_fd);
                exit(ret);
            } else {
                /* Parent process */
                close(conn_fd);
                if (pid < 0) {
                    atomic_fetch_sub_explicit(&active_sessions_count, 1, memory_order_relaxed);
                    fprintf(stderr, "%s: fork failed: %s\n", argv[0], strerror(errno));
                    ret = exit_not_running;
                    break;
                }
            }
        }
    }

exit:
    free(user);
    free(password);
    return ret;
}

/* Die if memory allocation fails. Note that we only use xalloc() etc
 * during startup; one msmtpd is running, out of memory conditions are
 * handled gracefully. */

void xalloc_die(void)
{
    fputs(strerror(ENOMEM), stderr);
    fputc('\n', stderr);
    exit(3);
}
