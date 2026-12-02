#include "lbr.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char marker[] = "# LBR log v1\n";

static bool write_all(int fd, const char *data, size_t length)
{
    while (length) 
    {
        ssize_t done = write(fd, data, length);
        if (done < 0 && errno == EINTR) continue;

        if (done <= 0) return false;
        data += done;
        length -= (size_t)done;
    }

    return true;
}

static bool log_name(const char *base, unsigned number, char out[PATH_MAX])
{
    int n = number == 1 ? snprintf(out, PATH_MAX, "%s", base) : snprintf(out, PATH_MAX, "%s_%u", base, number);
    return n >= 0 && n < PATH_MAX;
}

static bool valid_log_fd(int fd, size_t maximum, bool allow_empty, off_t *bytes)
{
    struct stat info;
    char header[sizeof marker - 1];
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
        info.st_uid != geteuid() || info.st_size < 0 || (uint64_t)info.st_size > maximum ||
        (info.st_size == 0 && !allow_empty) ||
        (info.st_size > 0 && (info.st_size < (off_t)sizeof header ||
        pread(fd, header, sizeof header, 0) != (ssize_t)sizeof header || memcmp(header, marker, sizeof header) != 0)))
        return false;
    if (bytes) *bytes = info.st_size;
    return true;
}

static bool existing_log(const char *path, size_t maximum, bool *exists)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
    {
        *exists = false;
        return errno == ENOENT;
    }
    *exists = true;
    bool ok = valid_log_fd(fd, maximum, false, NULL);
    close(fd);
    return ok;
}

static int open_log(const char *path, size_t maximum, bool exclusive, off_t *bytes)
{
    int flags = O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    int fd = open(path, flags | (exclusive ? O_EXCL : 0), 0640);
    if (fd < 0) return -1;
    if (!valid_log_fd(fd, maximum, true, bytes)) { close(fd); return -1; }
    if (*bytes == 0)
    {
        if (!write_all(fd, marker, sizeof marker - 1)) { close(fd); return -1; }
        *bytes = sizeof marker - 1;
    }
    return fd;
}

static bool rotate_log(const struct lbr_population *population, int *file, off_t *bytes)
{
    char active[PATH_MAX], source[PATH_MAX], target[PATH_MAX];
    bool exists;
    if (!log_name(population->log_file, 1, active) || !existing_log(active, population->log_max_bytes, &exists) || !exists)
        return false;
    for (unsigned i = 2; i <= population->log_max_files; ++i)
        if (!log_name(population->log_file, i, target) || !existing_log(target, population->log_max_bytes, &exists)) return false;
    close(*file);
    *file = -1;
    if (population->log_max_files == 1)
    {
        if (unlink(active) != 0) return false;
    }
    else
    {
        if (!log_name(population->log_file, population->log_max_files, target) ||
            !existing_log(target, population->log_max_bytes, &exists) || (exists && unlink(target) != 0)) return false;
        for (unsigned i = population->log_max_files; i > 2; --i)
        {
            if (!log_name(population->log_file, i - 1, source) || !log_name(population->log_file, i, target) ||
                !existing_log(source, population->log_max_bytes, &exists) || (exists && rename(source, target) != 0)) return false;
        }
        if (!log_name(population->log_file, 2, target) || rename(active, target) != 0) return false;
    }
    *file = open_log(active, population->log_max_bytes, true, bytes);
    return *file >= 0;
}

bool lbr_log_start(struct lbr_log *log, const struct lbr_population *population)
{
    *log = (struct lbr_log){.fd = -1, .pid = -1};
    int file = -1, lock = -1;
    off_t bytes = 0;
    if (population->log_file[0]) 
    {
        char lock_path[PATH_MAX], archive[PATH_MAX];
        struct stat info;
        if (snprintf(lock_path, sizeof lock_path, "%s.lock", population->log_file) >= (int)sizeof lock_path) return false;
        lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (lock < 0 || fstat(lock, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
            info.st_uid != geteuid() || info.st_size != 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) goto invalid_log;
        for (unsigned i = 2; i <= LBR_LOG_FILES_MAX; ++i)
        {
            bool exists;
            if (!log_name(population->log_file, i, archive) || !existing_log(archive, population->log_max_bytes, &exists) ||
                (exists && i > population->log_max_files && unlink(archive) != 0)) goto invalid_log;
        }
        file = open_log(population->log_file, population->log_max_bytes, false, &bytes);
        if (file < 0) goto invalid_log;
    }

    // Use a pipe to keep packet processing separate from log writes.
    int channel[2];
    if (pipe(channel) != 0) 
    { 
        if (file >= 0) close(file);
        if (lock >= 0) close(lock);
        return false; 
    }

    int flags = fcntl(channel[1], F_GETFL);
    if (flags < 0 || fcntl(channel[1], F_SETFL, flags | O_NONBLOCK) != 0) 
    {
        close(channel[0]); close(channel[1]); if (file >= 0) close(file);
        if (lock >= 0) close(lock);
        return false;
    }
    
    pid_t child = fork();
    if (child < 0) 
    { 
        close(channel[0]); close(channel[1]); if (file >= 0) close(file);
        if (lock >= 0) close(lock);
        return false; 
    }
    
    if (child == 0) 
    {
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_DFL);
        close(channel[1]);
        char message[LBR_LOG_LINE];
        size_t used = 0;
        for (;;) 
        {
            ssize_t got = read(channel[0], message + used, sizeof message - used);
            if (got < 0 && errno == EINTR) continue;
            
            if (got <= 0) break;
            
            used += (size_t)got;
            if (used != sizeof message) continue;
            
            used = 0;
            message[sizeof message - 1] = '\0';
            time_t now = time(NULL);
            struct tm utc;
            char stamp[32], line[LBR_LOG_LINE + 40];
            gmtime_r(&now, &utc);
            strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &utc);
            int n = snprintf(line, sizeof line, "%s %s\n", stamp, message);
            if (n < 0 || (size_t)n >= sizeof line) continue;

            if (file >= 0) 
            {
                if ((uint64_t)bytes + (size_t)n > population->log_max_bytes &&
                    !rotate_log(population, &file, &bytes))
                {
                    if (file >= 0) close(file);
                    file = -1;
                    const char notice[] = "LBR event=file_log_error action=stop_file_logging\n";
                    write_all(STDOUT_FILENO, notice, sizeof notice - 1);
                } 
                if (file >= 0 && !write_all(file, line, (size_t)n))
                {
                    close(file); file = -1;
                    const char notice[] = "LBR event=file_log_error action=stop_file_logging\n";
                    write_all(STDOUT_FILENO, notice, sizeof notice - 1);
                } 
                else if (file >= 0) bytes += n;
            }

            // The single logger may block on its sink; the packet process only writes to a bounded nonblocking pipe.
            if (!write_all(STDOUT_FILENO, line, (size_t)n)) break;
        }

        if (file >= 0) close(file);
        if (lock >= 0) close(lock);
        close(channel[0]);
        _exit(0);
    }

    close(channel[0]);
    if (file >= 0) close(file);
    if (lock >= 0) close(lock);

    log->fd = channel[1];
    log->pid = child;
    return true;
invalid_log:
    fprintf(stderr, "log path and archives must be owned regular LBR files within max_bytes\n");
    if (file >= 0) close(file);
    if (lock >= 0) close(lock);
    return false;
}

bool lbr_log_send(struct lbr_log *log, const char *line)
{
    char message[LBR_LOG_LINE] = {0};
    int length = snprintf(message, sizeof message, "%s", line);
    if (length < 0 || 
        (size_t)length >= sizeof message ||
        log->fd < 0 || 
        write(log->fd, message, sizeof message) != (ssize_t)sizeof message) 
        {
            ++log->dropped;
            return false;
        }
    return true;
}

void lbr_log_stop(struct lbr_log *log)
{
    if (log->fd >= 0) 
    { 
        close(log->fd); 
        log->fd = -1; 
    }

    if (log->pid <= 0) return;

    struct timespec pause = {0, 10000000};
    for (unsigned i = 0; i < 50; ++i) 
    {
        pid_t done = waitpid(log->pid, NULL, WNOHANG);
        if (done == log->pid || (done < 0 && errno == ECHILD)) 
        { 
            log->pid = -1; 
            return; 
        }
        
        nanosleep(&pause, NULL);
    }
    
    kill(log->pid, SIGTERM);
    for (unsigned i = 0; i < 50; ++i) 
    {
        if (waitpid(log->pid, NULL, WNOHANG) == log->pid) 
        { 
            log->pid = -1; 
            return; 
        }
        
        nanosleep(&pause, NULL);
    }
    kill(log->pid, SIGKILL);
    waitpid(log->pid, NULL, 0);
    log->pid = -1;
}
