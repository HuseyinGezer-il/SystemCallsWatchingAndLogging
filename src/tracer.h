/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/tracer.h
 * Açıklama: Tüm modüllerin paylaştığı sabitler, veri yapıları ve fonksiyon bildirimleri.
 */

#ifndef TRACER_H
#define TRACER_H

#ifdef __linux__

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define LOG_KLASORU "logs"
#define MAX_HEDEF 16
#define MAX_SUREC 512
#define MAX_PROC_TARAMA 2048
#define MAX_ATA_SUREC 64
#define TARAMA_PENCERESI_MS 2000
#define KAPATMA_BEKLEME_MS 200
#define PTRACE_CAGRI_BILGI_ISTEGI 0x420e
#define CAGRI_BILGI_GIRIS 1
#define CAGRI_BILGI_CIKIS 2
#define PTRACE_SECENEKLERI \
    (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | \
     PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC)

typedef struct {
    pid_t pid;
    char ad[64];
    char log_yolu[256];
    FILE *log_dosyasi;
    long toplam_cagri;
    pid_t son_yazilan_pid;
} HedefUygulama;

typedef struct {
    pid_t pid;
    pid_t ust_pid;
    int alt_surec;
    int hedef_indeks;
    char ad[64];
    int aktif;
    int ayrilacak;
    int cagri_icinde;
    long aktif_cagri;
    long long baslangic_ns;
} SurecBilgi;

typedef struct {
    pid_t pid;
    pid_t ppid;
    char ad[64];
    int secildi;
    int alt_surec;
    int hedef_indeks;
    pid_t ust_pid;
} ProcGirdi;

/* Linux 5.3+ çekirdek PTRACE_GET_SYSCALL_INFO yapısıyla birebir uyumlu düzen */
typedef struct {
    uint8_t op;
    uint8_t ayrilmis;
    uint16_t bayraklar;
    uint32_t mimari;
    uint64_t komut_isaretcisi;
    uint64_t yigin_isaretcisi;
    union {
        struct { uint64_t no; uint64_t argumanlar[6]; } giris;
        struct { int64_t donus; uint8_t hata_mi; } cikis;
        struct { uint64_t no; uint64_t argumanlar[6]; uint32_t seccomp_veri; } seccomp;
    } u;
} CagriBilgisi;

/* Durdurma sinyali durumu (src/yardimci.c içinde tanımlıdır) */
extern volatile sig_atomic_t durdur;
extern volatile sig_atomic_t yakalanan_sinyal;

/* src/yardimci.c: Sinyal, zaman ve x86_64 sistem çağrısı isim tablosu */
void sinyal_yoneticisini_kur(void);
const char *sinyal_adi(int sig);
long long zaman_ns_al(void);
long long zaman_ms_al(void);
void zaman_damgasi_al(char *tampon, size_t boyut);
const char *sistem_cagrisi_adi(long numara, char *yedek, size_t boyut);

/* src/proc_guvenlik.c: /proc okuma, güvenlik kontrolleri ve hedef PID doğrulama */
int sayisal_mi(const char *metin);
int surec_durum_oku(pid_t pid, pid_t *ppid_c, pid_t *tgid_c, char *durum_c);
int surec_adi_oku(pid_t pid, pid_t tid, char *ad, size_t boyut);
int kullanici_sureci_mi(pid_t pid);
void ata_surecleri_topla(pid_t *liste, int *sayi);
int pid_listede_mi(const pid_t *liste, int sayi, pid_t pid);
int kritik_sistem_sureci_mi(const char *ad);
int hedef_pid_dogrula(pid_t pid, const pid_t *ata_pidler, int ata_sayisi,
                      char *ad_cikti, size_t ad_boyut);

/* src/log_yazici.c: Log dosyası açma, kayıt yazma ve güvenli kapatma */
int hedef_loglarini_ac(HedefUygulama *hedefler, int hedef_sayisi);
void cagri_kaydi_yaz(HedefUygulama *hedef, const SurecBilgi *s, long cagri_no,
                     double sure_ms, int hatali, int devam_ediyor);
int guvenli_dosya_kapat(HedefUygulama *h, int sinyalle_durdu);

/* src/surec_tarama.c: Süreç listesi, ptrace bağlanma, /proc tarama ve ayrılma */
SurecBilgi *surec_bul(SurecBilgi *liste, int sayi, pid_t pid);
int ptrace_iletilecek_sinyal(int durum);
int grup_durdurma_mi(int durum);
void dinamik_alt_surec_kaydet(SurecBilgi *liste, int *sayi, pid_t yeni_pid,
                              pid_t ust_pid, int hedef_indeks);
void surecleri_tara(const HedefUygulama *hedefler, int hedef_sayisi,
                    SurecBilgi *liste, int *sayi);
void sureclerden_ayril(SurecBilgi *liste, int sayi);

/* src/cagri_izleme.c: Sistem çağrısı giriş/çıkış okuma ve olay izleme döngüsü */
void olaylari_izle(SurecBilgi *liste, int *sayi, HedefUygulama *hedefler,
                   int hedef_sayisi, long long sure_ms, int kapatma_modu);

#endif /* __linux__ */

#endif /* TRACER_H */
