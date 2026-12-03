/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/cagri_izleme.c
 * Açıklama: Sistem çağrısı giriş/çıkış bilgisini okuma, süre ölçme ve
 *           ptrace olaylarını (normal ve güvenli kapatma modunda) izleme.
 */

#include "tracer.h"

#ifdef __linux__

#include <errno.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux 5.3+ PTRACE_GET_SYSCALL_INFO ile giriş/çıkışı okur; eski çekirdekte GETREGS'e düşer */
static void sistem_cagrisi_isle(pid_t wpid, SurecBilgi *s, HedefUygulama *hedefler,
                                int hedef_sayisi, int sadece_cikis) {
    if (s->hedef_indeks < 0 || s->hedef_indeks >= hedef_sayisi) return;
    HedefUygulama *hedef = &hedefler[s->hedef_indeks];
    CagriBilgisi bilgi;
    memset(&bilgi, 0, sizeof(bilgi));

    if (ptrace(PTRACE_CAGRI_BILGI_ISTEGI, wpid, (void *)(uintptr_t)sizeof(bilgi), &bilgi) > 0) {
        if (bilgi.op == CAGRI_BILGI_GIRIS) {
            if (!sadece_cikis) {
                s->aktif_cagri = (long)bilgi.u.giris.no;
                s->baslangic_ns = zaman_ns_al();
                s->cagri_icinde = 1;
            }
            return;
        }
        if (bilgi.op == CAGRI_BILGI_CIKIS && (!sadece_cikis || s->cagri_icinde)) {
            double sure_ms = s->cagri_icinde ? (double)(zaman_ns_al() - s->baslangic_ns) / 1000000.0 : 0.0;
            long cagri_no = s->cagri_icinde ? s->aktif_cagri : -1;
#if defined(__x86_64__)
            if (cagri_no < 0) {
                struct user_regs_struct regs;
                if (ptrace(PTRACE_GETREGS, wpid, NULL, &regs) == 0) cagri_no = (long)regs.orig_rax;
            }
#endif
            cagri_kaydi_yaz(hedef, s, cagri_no, sure_ms, bilgi.u.cikis.hata_mi != 0, 0);
            s->cagri_icinde = 0;
        }
        return;
    }

#if defined(__x86_64__)
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, wpid, NULL, &regs) == 0) {
        long orig = (long)regs.orig_rax;
        long rax = (long)regs.rax;
        if (rax == -ENOSYS && !s->cagri_icinde) {
            if (!sadece_cikis) {
                s->aktif_cagri = orig;
                s->baslangic_ns = zaman_ns_al();
                s->cagri_icinde = 1;
            }
        } else if (!sadece_cikis || s->cagri_icinde) {
            double sure_ms = s->cagri_icinde ? (double)(zaman_ns_al() - s->baslangic_ns) / 1000000.0 : 0.0;
            cagri_kaydi_yaz(hedef, s, (orig >= 0) ? orig : s->aktif_cagri,
                            sure_ms, (rax < 0 && rax >= -4095), 0);
            s->cagri_icinde = 0;
        }
    }
#endif
}

/*
 * Normal izleme (kapatma_modu = 0) ve Ctrl+C sonrası yarım kalan çağrıları
 * tamamlama (kapatma_modu = 1) işlemlerini tek döngüde yürütür.
 */
void olaylari_izle(SurecBilgi *liste, int *sayi, HedefUygulama *hedefler,
                   int hedef_sayisi, long long sure_ms, int kapatma_modu) {
    long long bitis_ms = zaman_ms_al() + sure_ms;

    while ((kapatma_modu || !durdur) && zaman_ms_al() < bitis_ms) {
        int devam_var = 0;
        for (int i = 0; i < *sayi; i++) {
            if (liste[i].aktif && !liste[i].ayrilacak && (!kapatma_modu || liste[i].cagri_icinde)) {
                devam_var = 1;
                break;
            }
        }
        if (!devam_var) break;

        int durum = 0;
        pid_t wpid = waitpid(-1, &durum, __WALL | WNOHANG);
        if (wpid == 0) { usleep(100); continue; }
        if (wpid < 0) { if (errno == EINTR) continue; break; }

        SurecBilgi *s = surec_bul(liste, *sayi, wpid);
        if (WIFEXITED(durum) || WIFSIGNALED(durum)) {
            if (s != NULL) { s->aktif = 0; s->ayrilacak = 0; s->cagri_icinde = 0; }
            continue;
        }
        if (!WIFSTOPPED(durum)) continue;

        int sig = WSTOPSIG(durum);
        int olay = (durum >> 16) & 0xffff;
        int ilet = ptrace_iletilecek_sinyal(durum);

        if (s == NULL) {
            if (kapatma_modu) {
                ptrace(PTRACE_DETACH, wpid, NULL, (void *)(long)ilet);
                continue;
            }
            pid_t ppid = 0, tgid = 0;
            surec_durum_oku(wpid, &ppid, &tgid, NULL);
            pid_t ust = (tgid > 0 && tgid != wpid) ? tgid : ppid;
            SurecBilgi *ust_s = surec_bul(liste, *sayi, ust);
            dinamik_alt_surec_kaydet(liste, sayi, wpid, ust, ust_s ? ust_s->hedef_indeks : 0);
            s = surec_bul(liste, *sayi, wpid);
            ptrace(s ? PTRACE_SYSCALL : PTRACE_DETACH, wpid, NULL, (void *)(long)ilet);
            continue;
        }

        if (!s->aktif || s->ayrilacak) {
            ptrace(PTRACE_DETACH, wpid, NULL, (void *)(long)ilet);
            s->aktif = 0; s->ayrilacak = 0; s->cagri_icinde = 0;
            continue;
        }

        int devam_sinyal = 0;
        int ayril = 0;

        if (sig == (SIGTRAP | 0x80)) {
            sistem_cagrisi_isle(wpid, s, hedefler, hedef_sayisi, kapatma_modu);
            if (kapatma_modu) { s->cagri_icinde = 0; ayril = 1; }
        } else if (olay == PTRACE_EVENT_FORK || olay == PTRACE_EVENT_VFORK || olay == PTRACE_EVENT_CLONE) {
            unsigned long yeni_pid = 0;
            if (ptrace(PTRACE_GETEVENTMSG, wpid, NULL, &yeni_pid) == 0 && yeni_pid > 0) {
                dinamik_alt_surec_kaydet(liste, sayi, (pid_t)yeni_pid, wpid, s->hedef_indeks);
            }
            ayril = (kapatma_modu && !s->cagri_icinde);
        } else if (olay == PTRACE_EVENT_EXEC) {
            surec_adi_oku(wpid, 0, s->ad, sizeof(s->ad));
            if (!kapatma_modu && s->hedef_indeks >= 0 && s->hedef_indeks < hedef_sayisi &&
                hedefler[s->hedef_indeks].son_yazilan_pid == wpid) {
                hedefler[s->hedef_indeks].son_yazilan_pid = -1;
            }
            ayril = (kapatma_modu && !s->cagri_icinde);
        } else if (olay == PTRACE_EVENT_STOP) {
            if (grup_durdurma_mi(durum)) {
                if (!kapatma_modu) { ptrace(PTRACE_LISTEN, wpid, NULL, NULL); continue; }
                s->cagri_icinde = 0;
                ayril = 1;
            } else {
                ayril = (kapatma_modu && !s->cagri_icinde);
            }
        } else {
            devam_sinyal = sig;
            ayril = (kapatma_modu && !s->cagri_icinde);
        }

        if (ayril) {
            ptrace(PTRACE_DETACH, wpid, NULL, (void *)(long)devam_sinyal);
            s->aktif = 0;
        } else {
            ptrace(PTRACE_SYSCALL, wpid, NULL, (void *)(long)devam_sinyal);
        }
    }

    if (!kapatma_modu) return;

    /* Kapatma süresi sonunda hâlâ bloklu bekleyen çağrılar için bilgi notu yaz */
    for (int i = 0; i < *sayi; i++) {
        SurecBilgi *s = &liste[i];
        if (!s->aktif || s->ayrilacak || !s->cagri_icinde) continue;
        if (s->hedef_indeks >= 0 && s->hedef_indeks < hedef_sayisi) {
            double gecen_ms = (double)(zaman_ns_al() - s->baslangic_ns) / 1000000.0;
            cagri_kaydi_yaz(&hedefler[s->hedef_indeks], s, s->aktif_cagri, gecen_ms, 0, 1);
        }
        s->cagri_icinde = 0;
    }
}

#endif /* __linux__ */
