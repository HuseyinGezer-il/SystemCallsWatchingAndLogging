/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/main.c
 * Açıklama: Program giriş noktası, komut satırı parametreleri (-p, -t) ve ana izleme döngüsü.
 *
 * Derleme (Linux / WSL):
 *   make   (Makefile ile tum src modullerini derler)
 *
 * Kullanım (-p zorunludur):
 *   sudo ./syscall_tracer -p 4747               (Ctrl+C'ye kadar izle)
 *   sudo ./syscall_tracer -t 0 -p 4747 2089     (Çoklu PID, Ctrl+C'ye kadar)
 *   sudo ./syscall_tracer -t 1 -p 4747 -p 2089  (Çoklu PID, 1 tur)
 *   sudo ./syscall_tracer -t 3 -p 4747,2089     (Virgülle ayrılmış PID, 3 tur)
 */

#include "tracer.h"

#ifdef __linux__

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int pid_listesine_ekle(const char *metin, pid_t *pidler, int *sayi) {
    char kopya[256];
    snprintf(kopya, sizeof(kopya), "%s", metin);

    for (char *parca = kopya; parca != NULL; ) {
        char *virgul = strchr(parca, ',');
        if (virgul != NULL) *virgul = '\0';

        char *son = NULL;
        errno = 0;
        long deger = strtol(parca, &son, 10);
        if (*parca == '\0' || (son != NULL && *son != '\0') ||
            errno == ERANGE || deger <= 1 || deger > INT_MAX) {
            fprintf(stderr, "Hata: Gecersiz PID '%s'. PID 1'den buyuk bir tam sayi olmalidir.\n", parca);
            return -1;
        }
        pid_t yeni = (pid_t)deger;
        if (!pid_listede_mi(pidler, *sayi, yeni)) {
            if (*sayi >= MAX_HEDEF) {
                fprintf(stderr, "Hata: En fazla %d adet hedef PID verilebilir.\n", MAX_HEDEF);
                return -1;
            }
            pidler[(*sayi)++] = yeni;
        }
        parca = (virgul != NULL) ? (virgul + 1) : NULL;
    }
    return 0;
}

static void kullanim_goster(const char *program) {
    printf("Kullanim: %s [-t <tur_sayisi>] -p <PID> [PID2 ...]\n", program);
    printf("  -p <PID>  : (ZORUNLU) Izlenecek bir veya birden fazla PID (en fazla %d)\n", MAX_HEDEF);
    printf("  -t <sayi> : Tur sayisi (0 veya verilmezse Ctrl+C'ye kadar surekli)\n");
    printf("Log       : Her hedef icin ayri logs/<surec>_<pid>_syscalls.log\n");
    printf("Ornekler  :\n");
    printf("  sudo %s -p 4747\n", program);
    printf("  sudo %s -t 0 -p 4747 2089\n", program);
    printf("  sudo %s -t 1 -p 4747 -p 2089\n", program);
    printf("  sudo %s -t 3 -p 4747,2089\n", program);
}

int main(int argc, char *argv[]) {
    long hedef_tur = 0;
    pid_t hedef_pidler[MAX_HEDEF];
    int hedef_sayisi = 0, secenek;

    while ((secenek = getopt(argc, argv, "t:p:h")) != -1) {
        switch (secenek) {
            case 't': {
                char *son = NULL;
                errno = 0;
                long deger = strtol(optarg, &son, 10);
                if (*optarg == '\0' || (son != NULL && *son != '\0') || errno == ERANGE || deger < 0) {
                    fprintf(stderr, "Hata: -t parametresi 0 veya pozitif bir tam sayi olmalidir.\n");
                    return 1;
                }
                hedef_tur = deger;
                break;
            }
            case 'p':
                if (pid_listesine_ekle(optarg, hedef_pidler, &hedef_sayisi) != 0) return 1;
                while (optind < argc && argv[optind][0] != '-') {
                    if (pid_listesine_ekle(argv[optind++], hedef_pidler, &hedef_sayisi) != 0) return 1;
                }
                break;
            case 'h':
                kullanim_goster(argv[0]);
                return 0;
            default:
                kullanim_goster(argv[0]);
                return 1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Hata: Beklenmeyen arguman '%s'. Hedefler icin '-p <PID>' kullanin.\n", argv[optind]);
        kullanim_goster(argv[0]);
        return 1;
    }
    if (hedef_sayisi == 0) {
        fprintf(stderr, "Hata: -p parametresi zorunludur. En az bir hedef PID belirtmelisiniz.\n\n");
        kullanim_goster(argv[0]);
        return 1;
    }

    pid_t ata_pidler[MAX_ATA_SUREC];
    int ata_sayisi = 0;
    ata_surecleri_topla(ata_pidler, &ata_sayisi);

    HedefUygulama hedefler[MAX_HEDEF];
    memset(hedefler, 0, sizeof(hedefler));
    for (int i = 0; i < hedef_sayisi; i++) {
        hedefler[i].pid = hedef_pidler[i];
        hedefler[i].son_yazilan_pid = -1;
        if (hedef_pid_dogrula(hedefler[i].pid, ata_pidler, ata_sayisi,
                              hedefler[i].ad, sizeof(hedefler[i].ad)) != 0) {
            return 1;
        }
    }

    sinyal_yoneticisini_kur();
    if (hedef_loglarini_ac(hedefler, hedef_sayisi) != 0) {
        return 1;
    }

    printf("=== Linux ptrace Sistem Cagrisi Izleyici ===\n");
    if (hedef_tur > 0) printf("Tarama Turu : %ld\n", hedef_tur);
    else printf("Tarama Turu : Surekli (Durdurmak icin Ctrl+C)\n");
    printf("Hedefler (%d):\n", hedef_sayisi);
    for (int i = 0; i < hedef_sayisi; i++) {
        printf("  - %s (PID: %d) -> %s\n",
               hedefler[i].ad[0] ? hedefler[i].ad : "Adsiz Surec",
               (int)hedefler[i].pid, hedefler[i].log_yolu);
    }
    printf("\n");

    static SurecBilgi surecler[MAX_SUREC];
    int surec_sayisi = 0;
    long tur = 0;

    while (!durdur && (hedef_tur == 0 || tur < hedef_tur)) {
        tur++;
        surecleri_tara(hedefler, hedef_sayisi, surecler, &surec_sayisi);

        int izlenen = 0;
        for (int i = 0; i < surec_sayisi; i++) {
            if (surecler[i].aktif && !surecler[i].ayrilacak) izlenen++;
        }

        if (izlenen > 0) {
            if (!durdur) {
                printf("[Tur %ld] %d surec/is parcacigi izleniyor (%d ms)...\n",
                       tur, izlenen, TARAMA_PENCERESI_MS);
                olaylari_izle(surecler, &surec_sayisi, hedefler, hedef_sayisi, TARAMA_PENCERESI_MS, 0);
                if (durdur) {
                    printf("\n[BILGI] %s alindi. Guvenli kapatma baslatiliyor...\n",
                           sinyal_adi((int)yakalanan_sinyal));
                    olaylari_izle(surecler, &surec_sayisi, hedefler, hedef_sayisi, KAPATMA_BEKLEME_MS, 1);
                }
            } else {
                printf("\n[BILGI] %s alindi. Bagli sureclerden ayrilip guvenli kapatma yapiliyor...\n",
                       sinyal_adi((int)yakalanan_sinyal));
            }
            sureclerden_ayril(surecler, surec_sayisi);
        } else {
            if (surec_sayisi > 0) sureclerden_ayril(surecler, surec_sayisi);
            if (!durdur) {
                printf("[Tur %ld] Hedef sureclerin tamami sonlandi. Izleme bitiriliyor.\n", tur);
                break;
            }
        }
    }

    int kapatma_hatasi = 0;
    for (int i = 0; i < hedef_sayisi; i++) {
        if (guvenli_dosya_kapat(&hedefler[i], durdur) != 0) {
            fprintf(stderr, "\nUyari: Log dosyasi diske yazilirken hata olustu: %s\n",
                    hedefler[i].log_yolu);
            kapatma_hatasi = 1;
        }
    }
    if (kapatma_hatasi) return 1;

    if (durdur) {
        printf("\nGuvenli kapatma tamamlandi (%s). Kaydedilen log dosyalari:\n",
               sinyal_adi((int)yakalanan_sinyal));
    } else {
        printf("\nIzleme tamamlandi. Kaydedilen log dosyalari:\n");
    }
    for (int i = 0; i < hedef_sayisi; i++) {
        printf("  - %s (%ld sistem cagrisi)\n", hedefler[i].log_yolu, hedefler[i].toplam_cagri);
    }
    return 0;
}

#else

#include <stdio.h>

int main(void) {
    printf("Bilgi: ptrace tabanli C izleyicisi Linux cekirdegi gerektirir.\n");
    printf("Lutfen Linux veya WSL uzerinde 'make' veya 'gcc -Wall -Wextra src/*.c -o syscall_tracer' ile derleyin.\n");
    return 0;
}

#endif /* __linux__ */
