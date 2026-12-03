/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/yardimci.c
 * Açıklama: Sinyal yönetimi, zaman ölçümü ve Linux x86_64 sistem çağrısı isim tablosu.
 */

#include "tracer.h"

#ifdef __linux__

#include <string.h>
#include <sys/time.h>
#include <time.h>

volatile sig_atomic_t durdur = 0;
volatile sig_atomic_t yakalanan_sinyal = 0;

/* --- Sinyal Yönetimi --- */

static void sinyal_yakala(int sig) {
    if (!durdur) {
        yakalanan_sinyal = sig;
    }
    durdur = 1;
}

void sinyal_yoneticisini_kur(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sinyal_yakala;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* SA_RESTART yok: bekleme çağrıları sinyalde hemen kesilir */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
}

const char *sinyal_adi(int sig) {
    if (sig == SIGINT)  return "SIGINT (Ctrl+C)";
    if (sig == SIGTERM) return "SIGTERM";
    if (sig == SIGHUP)  return "SIGHUP";
    return "SINYAL";
}

/* --- Zaman Ölçümü ve Zaman Damgası --- */

long long zaman_ns_al(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

long long zaman_ms_al(void) {
    return zaman_ns_al() / 1000000LL;
}

void zaman_damgasi_al(char *tampon, size_t boyut) {
    struct timeval tv;
    struct tm *yerel;
    char tarih[24];

    gettimeofday(&tv, NULL);
    yerel = localtime(&tv.tv_sec);
    if (yerel != NULL) {
        strftime(tarih, sizeof(tarih), "%Y-%m-%d %H:%M:%S", yerel);
    } else {
        snprintf(tarih, sizeof(tarih), "1970-01-01 00:00:00");
    }
    snprintf(tampon, boyut, "%s.%03ld", tarih, (long)(tv.tv_usec / 1000));
}

/* --- Sistem Çağrısı İsim Tablosu --- */

/* Linux x86_64 sistem çağrısı numaralarını okunabilir isimlere çevirir */
const char *sistem_cagrisi_adi(long numara, char *yedek, size_t boyut) {
    static const struct { long no; const char *ad; } tablo[] = {
        {0, "read"}, {1, "write"}, {2, "open"}, {3, "close"},
        {4, "stat"}, {5, "fstat"}, {6, "lstat"}, {7, "poll"},
        {8, "lseek"}, {9, "mmap"}, {10, "mprotect"}, {11, "munmap"},
        {12, "brk"}, {13, "rt_sigaction"}, {14, "rt_sigprocmask"}, {15, "rt_sigreturn"},
        {16, "ioctl"}, {17, "pread64"}, {18, "pwrite64"}, {19, "readv"},
        {20, "writev"}, {21, "access"}, {22, "pipe"}, {23, "select"},
        {24, "sched_yield"}, {25, "mremap"}, {28, "madvise"}, {32, "dup"},
        {33, "dup2"}, {35, "nanosleep"}, {39, "getpid"}, {41, "socket"},
        {42, "connect"}, {43, "accept"}, {44, "sendto"}, {45, "recvfrom"},
        {46, "sendmsg"}, {47, "recvmsg"}, {56, "clone"}, {57, "fork"},
        {59, "execve"}, {60, "exit"}, {61, "wait4"}, {62, "kill"},
        {63, "uname"}, {72, "fcntl"}, {78, "getdents"}, {79, "getcwd"},
        {80, "chdir"}, {82, "rename"}, {83, "mkdir"}, {84, "rmdir"},
        {87, "unlink"}, {89, "readlink"}, {102, "getuid"}, {104, "getgid"},
        {107, "geteuid"}, {108, "getegid"}, {110, "getppid"}, {158, "arch_prctl"},
        {186, "gettid"}, {202, "futex"}, {217, "getdents64"}, {219, "restart_syscall"},
        {228, "clock_gettime"}, {230, "clock_nanosleep"}, {231, "exit_group"},
        {232, "epoll_wait"}, {233, "epoll_ctl"}, {253, "inotify_init"},
        {254, "inotify_add_watch"}, {255, "inotify_rm_watch"}, {257, "openat"},
        {258, "mkdirat"}, {262, "newfstatat"}, {263, "unlinkat"}, {264, "renameat"},
        {267, "readlinkat"}, {269, "faccessat"}, {270, "pselect6"}, {271, "ppoll"},
        {273, "set_robust_list"}, {280, "utimensat"}, {281, "epoll_pwait"},
        {288, "accept4"}, {291, "epoll_create1"}, {292, "dup3"}, {293, "pipe2"},
        {294, "inotify_init1"}, {302, "prlimit64"}, {316, "renameat2"},
        {318, "getrandom"}, {332, "statx"}, {334, "rseq"}, {435, "clone3"},
        {439, "faccessat2"}
    };

    for (size_t i = 0; i < sizeof(tablo) / sizeof(tablo[0]); i++) {
        if (tablo[i].no == numara) {
            return tablo[i].ad;
        }
    }
    snprintf(yedek, boyut, "syscall_%ld", numara);
    return yedek;
}

#endif /* __linux__ */
