/* Process-lifetime self-pipe. Initialize before installing handlers or starting
 * workers; never close/reuse the descriptors while a handler could use them. */
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static int wake_pipe[2] = {-1, -1};

int pw_wake_init(void) {
    int fd[2];
    if (wake_pipe[0] >= 0) return 0;
    if (pipe(fd) < 0) return -1;
    if (fcntl(fd[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(fd[1], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(fd[1], F_SETFL, O_NONBLOCK) < 0) {
        close(fd[0]);
        close(fd[1]);
        return -1;
    }
    wake_pipe[0] = fd[0];
    wake_pipe[1] = fd[1];
    return 0;
}

/* Async-signal-safe. A full pipe already guarantees a wake. Pending event
 * kinds live in atomics, not in the pipe, so EAGAIN cannot drop an event. */
void pw_wake_notify(void) {
    int saved = errno;
    char byte = 0;
    while (write(wake_pipe[1], &byte, 1) < 0 && errno == EINTR) {}
    errno = saved;
}

int pw_wake_wait(void) {
    char buf[256];
    ssize_t n;
    do { n = read(wake_pipe[0], buf, sizeof(buf)); } while (n < 0 && errno == EINTR);
    return n > 0 ? 0 : -1;
}
