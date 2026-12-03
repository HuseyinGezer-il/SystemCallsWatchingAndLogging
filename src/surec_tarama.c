/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/surec_tarama.c
 * Açıklama: Süreç listesi yönetimi, PTRACE_SEIZE ile güvenli bağlanma, /proc ve
 *           alt süreç/iş parçacığı taraması ve süreçlerden güvenli ayrılma.
 */

#include "tracer.h"

#ifdef __linux__

#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

/* --- Süreç Listesi ve Durum Yardımcıları --- */

SurecBilgi *surec_bul(SurecBilgi *liste, int sayi, pid_t pid) {
    for (int i = 0; i < sayi; i++) {
        if (liste[i].pid == pid) return &liste[i];
    }
    return NULL;
}

int ptrace_iletilecek_sinyal(int durum) {
    int sig = WSTOPSIG(durum);
    int olay = (durum >> 16) & 0xffff;
    return (olay != 0 || sig == (SIGTRAP | 0x80)) ? 0 : sig;
}

int grup_durdurma_mi(int durum) {
    int sig = WSTOPSIG(durum);
    int olay = (durum >> 16) & 0xffff;
    return olay == PTRACE_EVENT_STOP &&
           (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU);
}

static void surec_kaydi_ekle(SurecBilgi *liste, int *sayi, pid_t pid, pid_t ust_pid,
                             int alt_surec, int hedef_indeks, const char *ad, int ayrilacak) {
    SurecBilgi *s = &liste[*sayi];
    memset(s, 0, sizeof(*s));
    s->pid = pid;
    s->ust_pid = ust_pid;
    s->alt_surec = alt_surec;
    s->hedef_indeks = (hedef_indeks >= 0) ? hedef_indeks : 0;
    if (ad != NULL) snprintf(s->ad, sizeof(s->ad), "%s", ad);
    s->aktif = 1;
    s->ayrilacak = ayrilacak;
    s->aktif_cagri = -1;
    (*sayi)++;
}

/* --- ptrace Bağlanma ve Alt Süreç Kaydı --- */

static void surece_baglan(pid_t pid, pid_t ust_pid, int alt_surec, int hedef_indeks,
                          const char *ad, SurecBilgi *liste, int *sayi) {
    int durum = 0, durdu = 0;

    if (durdur || *sayi >= MAX_SUREC || surec_bul(liste, *sayi, pid) != NULL) return;
    if (ptrace(PTRACE_SEIZE, pid, NULL, (void *)(unsigned long)PTRACE_SECENEKLERI) == -1) return;
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return;
    }

    for (int i = 0; i < 50; i++) {
        pid_t res = waitpid(pid, &durum, __WALL | WNOHANG);
        if (res > 0) {
            if (WIFEXITED(durum) || WIFSIGNALED(durum)) return;
            if (WIFSTOPPED(durum)) { durdu = 1; break; }
        } else if (res == -1 && errno != EINTR) {
            return;
        }
        usleep(1000);
    }

    if (!durdu) {
        if (ptrace(PTRACE_DETACH, pid, NULL, NULL) != 0) {
            surec_kaydi_ekle(liste, sayi, pid, ust_pid, alt_surec, hedef_indeks, NULL, 1);
        }
        return;
    }

    int ilet = ptrace_iletilecek_sinyal(durum);
    if (durdur || grup_durdurma_mi(durum)) {
        ptrace(PTRACE_DETACH, pid, NULL, (void *)(long)(durdur ? ilet : 0));
        return;
    }
    if (ptrace(PTRACE_SYSCALL, pid, NULL, (void *)(long)ilet) == -1) {
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return;
    }
    surec_kaydi_ekle(liste, sayi, pid, ust_pid, alt_surec, hedef_indeks, ad, 0);
}

void dinamik_alt_surec_kaydet(SurecBilgi *liste, int *sayi, pid_t yeni_pid,
                              pid_t ust_pid, int hedef_indeks) {
    SurecBilgi *s = surec_bul(liste, *sayi, yeni_pid);
    if (s != NULL) {
        if (ust_pid > 0) { s->ust_pid = ust_pid; s->alt_surec = 1; }
        if (hedef_indeks >= 0) s->hedef_indeks = hedef_indeks;
        if (s->ad[0] == '\0' && !surec_adi_oku(yeni_pid, 0, s->ad, sizeof(s->ad)) && ust_pid > 0) {
            surec_adi_oku(ust_pid, yeni_pid, s->ad, sizeof(s->ad));
        }
        return;
    }
    if (*sayi >= MAX_SUREC) return;

    char ad[64] = "";
    if (!surec_adi_oku(yeni_pid, 0, ad, sizeof(ad)) && ust_pid > 0) {
        surec_adi_oku(ust_pid, yeni_pid, ad, sizeof(ad));
    }
    surec_kaydi_ekle(liste, sayi, yeni_pid, ust_pid, 1, hedef_indeks, ad, 0);
}

/* --- /proc Taraması ve Güvenli Ayrılma --- */

void surecleri_tara(const HedefUygulama *hedefler, int hedef_sayisi,
                    SurecBilgi *liste, int *sayi) {
    static ProcGirdi tum[MAX_PROC_TARAMA];
    pid_t ata_pidler[MAX_ATA_SUREC];
    int ata_sayisi = 0, toplam = 0, bulundu[MAX_HEDEF];
    DIR *proc_dir = opendir("/proc");
    struct dirent *girdi;

    *sayi = 0;
    memset(bulundu, 0, sizeof(bulundu));
    if (proc_dir == NULL) { perror("/proc acilamadi"); return; }
    ata_surecleri_topla(ata_pidler, &ata_sayisi);

    /* 1. Aşama: Kullanıcı süreçlerini topla ve hedef PID'leri işaretle */
    while (!durdur && (girdi = readdir(proc_dir)) != NULL && toplam < MAX_PROC_TARAMA) {
        if (!sayisal_mi(girdi->d_name)) continue;
        pid_t pid = (pid_t)strtol(girdi->d_name, NULL, 10);
        if (pid <= 1 || pid_listede_mi(ata_pidler, ata_sayisi, pid) || !kullanici_sureci_mi(pid)) continue;

        pid_t ppid = 0;
        char durum = '?';
        if (!surec_durum_oku(pid, &ppid, NULL, &durum) || durum == 'T' || durum == 't' || durum == 'Z') continue;

        ProcGirdi *g = &tum[toplam];
        g->pid = pid;
        g->ppid = ppid;
        surec_adi_oku(pid, 0, g->ad, sizeof(g->ad));
        if (kritik_sistem_sureci_mi(g->ad)) continue;

        int idx = -1;
        for (int k = 0; k < hedef_sayisi; k++) {
            if (hedefler[k].pid == pid) { idx = k; break; }
        }
        g->secildi = (idx >= 0);
        g->alt_surec = 0;
        g->hedef_indeks = idx;
        g->ust_pid = 0;
        if (idx >= 0) bulundu[idx] = 1;
        toplam++;
    }
    closedir(proc_dir);
    if (durdur) return;

    /* 2. Aşama: Hedef PID'lerin tüm alt süreç ağacını (PPid üzerinden) işaretle */
    int degisti;
    do {
        degisti = 0;
        for (int i = 0; i < toplam; i++) {
            if (tum[i].alt_surec || tum[i].ppid <= 1) continue;
            for (int j = 0; j < toplam; j++) {
                if (j != i && tum[j].secildi && tum[j].pid == tum[i].ppid) {
                    if (!tum[i].secildi) {
                        tum[i].secildi = 1;
                        tum[i].hedef_indeks = tum[j].hedef_indeks;
                    }
                    tum[i].alt_surec = 1;
                    tum[i].ust_pid = tum[i].ppid;
                    degisti = 1;
                    break;
                }
            }
        }
    } while (degisti);

    /* 3. Aşama: Seçili süreçlere ve iş parçacıklarına (/proc/<pid>/task) bağlan */
    for (int i = 0; i < toplam && *sayi < MAX_SUREC && !durdur; i++) {
        if (!tum[i].secildi) continue;
        surece_baglan(tum[i].pid, tum[i].ust_pid, tum[i].alt_surec,
                      tum[i].hedef_indeks, tum[i].ad, liste, sayi);

        char yol[128];
        snprintf(yol, sizeof(yol), "/proc/%d/task", (int)tum[i].pid);
        DIR *tdir = opendir(yol);
        if (tdir == NULL) continue;
        struct dirent *tg;
        while (!durdur && (tg = readdir(tdir)) != NULL && *sayi < MAX_SUREC) {
            if (!sayisal_mi(tg->d_name)) continue;
            pid_t tid = (pid_t)strtol(tg->d_name, NULL, 10);
            if (tid <= 0 || tid == tum[i].pid) continue;
            char tid_ad[64];
            surec_adi_oku(tum[i].pid, tid, tid_ad, sizeof(tid_ad));
            surece_baglan(tid, tum[i].pid, 1, tum[i].hedef_indeks, tid_ad, liste, sayi);
        }
        closedir(tdir);
    }

    /* 4. Aşama: Hedef doğrudan bir iş parçacığı (TID) ise ona doğrudan bağlan */
    for (int i = 0; i < hedef_sayisi && *sayi < MAX_SUREC && !durdur; i++) {
        if (bulundu[i]) continue;
        pid_t tid = hedefler[i].pid, tgid = 0;
        char durum = '?';
        if (surec_durum_oku(tid, NULL, &tgid, &durum) && tgid > 0 && tgid != tid &&
            !pid_listede_mi(ata_pidler, ata_sayisi, tgid) &&
            durum != 'T' && durum != 't' && durum != 'Z') {
            char tgid_ad[64] = "", tid_ad[64] = "";
            surec_adi_oku(tgid, 0, tgid_ad, sizeof(tgid_ad));
            if (!surec_adi_oku(tgid, tid, tid_ad, sizeof(tid_ad))) surec_adi_oku(tid, 0, tid_ad, sizeof(tid_ad));
            if (!kritik_sistem_sureci_mi(tgid_ad) && !kritik_sistem_sureci_mi(tid_ad)) {
                surece_baglan(tid, 0, 0, i, tid_ad, liste, sayi);
            }
        }
    }
}

static int durumdan_ayril(pid_t pid, int durum, int *cocuk_olustu) {
    if (WIFEXITED(durum) || WIFSIGNALED(durum)) return 1;
    if (WIFSTOPPED(durum)) {
        int olay = (durum >> 16) & 0xffff;
        if (cocuk_olustu != NULL &&
            (olay == PTRACE_EVENT_FORK || olay == PTRACE_EVENT_VFORK || olay == PTRACE_EVENT_CLONE)) {
            *cocuk_olustu = 1;
        }
        ptrace(PTRACE_DETACH, pid, NULL, (void *)(long)ptrace_iletilecek_sinyal(durum));
        return 1;
    }
    return 0;
}

void sureclerden_ayril(SurecBilgi *liste, int sayi) {
    int cocuk_olustu = 0;

    for (int i = 0; i < sayi; i++) {
        if (!liste[i].aktif) continue;
        pid_t pid = liste[i].pid;
        int durum = 0, ayrildi = 0;

        pid_t res = waitpid(pid, &durum, __WALL | WNOHANG);
        if (res > 0) ayrildi = durumdan_ayril(pid, durum, &cocuk_olustu);
        else if (res == -1 && errno != EINTR) ayrildi = 1;

        if (!ayrildi) {
            ptrace(PTRACE_INTERRUPT, pid, NULL, NULL);
            for (int d = 0; d < 50; d++) {
                res = waitpid(pid, &durum, __WALL | WNOHANG);
                if (res > 0 && durumdan_ayril(pid, durum, &cocuk_olustu)) { ayrildi = 1; break; }
                if (res == -1 && errno != EINTR) break;
                usleep(1000);
            }
        }
        if (!ayrildi) ptrace(PTRACE_DETACH, pid, NULL, NULL);
        liste[i].aktif = 0;
        liste[i].ayrilacak = 0;
        liste[i].cagri_icinde = 0;
    }

    /* Tur bitiminde fork/clone ile yeni doğmuş sahipsiz alt süreçleri de serbest bırak */
    for (int t = 0; t < (cocuk_olustu ? 10 : 1); t++) {
        int olay_var = 0;
        for (;;) {
            int durum = 0;
            pid_t wpid = waitpid(-1, &durum, __WALL | WNOHANG);
            if (wpid <= 0) break;
            olay_var = 1;
            durumdan_ayril(wpid, durum, NULL);
        }
        if (!cocuk_olustu && !olay_var) break;
        usleep(1000);
    }
}

#endif /* __linux__ */
