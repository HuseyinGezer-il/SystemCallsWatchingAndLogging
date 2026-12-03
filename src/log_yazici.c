/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/log_yazici.c
 * Açıklama: Hedef log dosyalarını açma, süreç başlığı / çağrı satırı yazma ve
 *           fflush + fsync ile güvenli kapatma işlemleri.
 */

#include "tracer.h"

#ifdef __linux__

#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static void dosya_adi_temizle(const char *girdi, char *cikti, size_t boyut) {
    size_t i = 0;
    if (boyut == 0) return;
    if (girdi != NULL) {
        for (; girdi[i] != '\0' && i < boyut - 1; i++) {
            unsigned char c = (unsigned char)girdi[i];
            cikti[i] = (isalnum(c) || c == '.' || c == '-' || c == '_') ? (char)c : '_';
        }
    }
    cikti[i] = '\0';
    if (cikti[0] == '\0') snprintf(cikti, boyut, "surec");
    else if (cikti[0] == '.') cikti[0] = '_';
}

int hedef_loglarini_ac(HedefUygulama *hedefler, int hedef_sayisi) {
    if (mkdir(LOG_KLASORU, 0755) == -1 && errno != EEXIST) {
        perror("logs klasoru olusturulamadi");
        return -1;
    }

    for (int i = 0; i < hedef_sayisi; i++) {
        if (hedefler[i].ad[0] != '\0') {
            char temiz[128];
            dosya_adi_temizle(hedefler[i].ad, temiz, sizeof(temiz));
            snprintf(hedefler[i].log_yolu, sizeof(hedefler[i].log_yolu), "%s/%s_%d_syscalls.log",
                     LOG_KLASORU, temiz, (int)hedefler[i].pid);
        } else {
            snprintf(hedefler[i].log_yolu, sizeof(hedefler[i].log_yolu), "%s/pid_%d_syscalls.log",
                     LOG_KLASORU, (int)hedefler[i].pid);
        }
        hedefler[i].log_dosyasi = fopen(hedefler[i].log_yolu, "w");
        if (hedefler[i].log_dosyasi == NULL) {
            perror("Log dosyasi acilamadi");
            for (int j = 0; j < i; j++) {
                fclose(hedefler[j].log_dosyasi);
                hedefler[j].log_dosyasi = NULL;
            }
            return -1;
        }
    }
    return 0;
}

static void baslik_yaz(FILE *dosya, const SurecBilgi *s) {
    char baslik[256], ust_str[24];

    if (s->alt_surec) {
        if (s->ust_pid > 0) snprintf(ust_str, sizeof(ust_str), "%d", (int)s->ust_pid);
        else snprintf(ust_str, sizeof(ust_str), "-");

        if (s->ad[0] != '\0') {
            snprintf(baslik, sizeof(baslik), "\n# === [ALT SUREC] %s (ID: %d | UST_PID: %s) ===\n",
                     s->ad, (int)s->pid, ust_str);
        } else {
            snprintf(baslik, sizeof(baslik), "\n# === [ALT SUREC] ID: %d (UST_PID: %s) ===\n",
                     (int)s->pid, ust_str);
        }
    } else if (s->ad[0] != '\0') {
        snprintf(baslik, sizeof(baslik), "\n# === [ANA SUREC] %s (ID: %d) ===\n",
                 s->ad, (int)s->pid);
    } else {
        snprintf(baslik, sizeof(baslik), "\n# === [ANA SUREC] ID: %d ===\n", (int)s->pid);
    }

    fputs(baslik, dosya);
    fflush(dosya);
    fputs(baslik, stdout);
}

void cagri_kaydi_yaz(HedefUygulama *hedef, const SurecBilgi *s, long cagri_no,
                     double sure_ms, int hatali, int devam_ediyor) {
    char zaman[40], yedek[32], ust_str[24], satir[768];
    if (hedef == NULL || hedef->log_dosyasi == NULL) return;

    if (!devam_ediyor && hedef->son_yazilan_pid != s->pid) {
        baslik_yaz(hedef->log_dosyasi, s);
        hedef->son_yazilan_pid = s->pid;
    }

    if (s->alt_surec && s->ust_pid > 0) snprintf(ust_str, sizeof(ust_str), "%d", (int)s->ust_pid);
    else snprintf(ust_str, sizeof(ust_str), "-");

    zaman_damgasi_al(zaman, sizeof(zaman));
    const char *cagri_adi = sistem_cagrisi_adi(cagri_no, yedek, sizeof(yedek));
    const char *tur_str = s->alt_surec ? "ALT" : "ANA";
    const char *ad_str = (s->ad[0] != '\0') ? s->ad : "-";

    if (devam_ediyor) {
        snprintf(satir, sizeof(satir),
                 "# [DEVAM EDEN CAGRI] %s | PID: %d | TUR: %s | UST_PID: %s | UYGULAMA: %s | CAGRI: %s | GECEN_MS: %.3f\n",
                 zaman, (int)s->pid, tur_str, ust_str, ad_str, cagri_adi, sure_ms);
    } else {
        snprintf(satir, sizeof(satir),
                 "%s | PID: %d | TUR: %s | UST_PID: %s | UYGULAMA: %s | CAGRI: %s | SURE_MS: %.3f | DURUM: %s\n",
                 zaman, (int)s->pid, tur_str, ust_str, ad_str, cagri_adi,
                 sure_ms, hatali ? "HATA" : "BASARILI");
    }

    fputs(satir, hedef->log_dosyasi);
    fflush(hedef->log_dosyasi);
    printf("%s%s", devam_ediyor ? "  " : "  -> ", satir);
    if (!devam_ediyor) hedef->toplam_cagri++;
}

int guvenli_dosya_kapat(HedefUygulama *h, int sinyalle_durdu) {
    int hata = 0;
    if (h == NULL || h->log_dosyasi == NULL) return 0;

    if (sinyalle_durdu) {
        fprintf(h->log_dosyasi,
                "\n# === [GUVENLI KAPATMA] %s alindi, toplam %ld sistem cagrisi kaydedildi ===\n",
                sinyal_adi((int)yakalanan_sinyal), h->toplam_cagri);
    }
    if (fflush(h->log_dosyasi) != 0) hata = 1;

    int fd = fileno(h->log_dosyasi);
    if (fd >= 0) {
        int rc;
        do { rc = fsync(fd); } while (rc == -1 && errno == EINTR);
        if (rc != 0 && errno != EINVAL && errno != EROFS) hata = 1;
    }
    if (ferror(h->log_dosyasi)) hata = 1;
    if (fclose(h->log_dosyasi) != 0) hata = 1;
    h->log_dosyasi = NULL;
    return hata ? -1 : 0;
}

#endif /* __linux__ */
