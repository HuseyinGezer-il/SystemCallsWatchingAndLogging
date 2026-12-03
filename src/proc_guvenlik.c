/*
 * Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
 * Dosya: src/proc_guvenlik.c
 * Açıklama: /proc dosya sisteminden süreç bilgisi okuma, ata süreç / kritik sistem
 *           süreci koruması ve hedef PID doğrulama işlemleri.
 */

#include "tracer.h"

#ifdef __linux__

#include <ctype.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* --- /proc Okuma Yardımcıları --- */

int sayisal_mi(const char *metin) {
    if (metin == NULL || *metin == '\0') {
        return 0;
    }
    for (const char *p = metin; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

int surec_durum_oku(pid_t pid, pid_t *ppid_c, pid_t *tgid_c, char *durum_c) {
    char yol[128], satir[256];
    pid_t ppid = 0, tgid = pid;
    char durum = '?';
    int bulunan = 0;

    snprintf(yol, sizeof(yol), "/proc/%d/status", (int)pid);
    FILE *f = fopen(yol, "r");
    if (f == NULL) {
        return 0;
    }
    while (fgets(satir, sizeof(satir), f) != NULL && bulunan < 3) {
        if (strncmp(satir, "State:", 6) == 0) {
            char *p = satir + 6;
            while (*p == ' ' || *p == '\t') p++;
            if (*p != '\0') durum = *p;
            bulunan++;
        } else if (strncmp(satir, "Tgid:", 5) == 0) {
            tgid = (pid_t)strtol(satir + 5, NULL, 10);
            bulunan++;
        } else if (strncmp(satir, "PPid:", 5) == 0) {
            ppid = (pid_t)strtol(satir + 5, NULL, 10);
            bulunan++;
        }
    }
    fclose(f);

    if (ppid_c != NULL)  *ppid_c = ppid;
    if (tgid_c != NULL)  *tgid_c = tgid;
    if (durum_c != NULL) *durum_c = durum;
    return 1;
}

int surec_adi_oku(pid_t pid, pid_t tid, char *ad, size_t boyut) {
    char yol[128];
    if (boyut == 0) return 0;
    ad[0] = '\0';

    if (tid > 0 && tid != pid) {
        snprintf(yol, sizeof(yol), "/proc/%d/task/%d/comm", (int)pid, (int)tid);
    } else {
        snprintf(yol, sizeof(yol), "/proc/%d/comm", (int)pid);
    }

    int fd = open(yol, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, ad, boyut - 1);
    close(fd);
    if (n <= 0) {
        ad[0] = '\0';
        return 0;
    }
    ad[n] = '\0';
    for (size_t i = 0; ad[i] != '\0'; i++) {
        if (ad[i] == '\n' || ad[i] == '\r') { ad[i] = '\0'; break; }
        if (ad[i] == '|') ad[i] = '_';
    }
    return ad[0] != '\0';
}

/* Çekirdek iş parçacıklarının (kernel thread) /proc/<pid>/cmdline dosyası boştur */
int kullanici_sureci_mi(pid_t pid) {
    char yol[128], tampon[16];
    snprintf(yol, sizeof(yol), "/proc/%d/cmdline", (int)pid);
    int fd = open(yol, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, tampon, sizeof(tampon));
    close(fd);
    return n > 0;
}

/* --- Güvenlik ve Kilitlenme Koruması --- */

/* Kendi PID'imizden PID 1'e kadar tüm ata süreçleri (sudo, bash, terminal, sshd) toplar */
void ata_surecleri_topla(pid_t *liste, int *sayi) {
    pid_t mevcut = getpid();
    *sayi = 0;
    while (mevcut > 1 && *sayi < MAX_ATA_SUREC) {
        for (int i = 0; i < *sayi; i++) {
            if (liste[i] == mevcut) return;
        }
        liste[(*sayi)++] = mevcut;
        pid_t ust = 0;
        if (!surec_durum_oku(mevcut, &ust, NULL, NULL) || ust <= 1) break;
        mevcut = ust;
    }
}

int pid_listede_mi(const pid_t *liste, int sayi, pid_t pid) {
    for (int i = 0; i < sayi; i++) {
        if (liste[i] == pid) return 1;
    }
    return 0;
}

/* İzlenmesi işletim sistemini, masaüstünü veya sanal makineyi dondurabilecek kritik süreçler */
int kritik_sistem_sureci_mi(const char *ad) {
    static const char *const korunanlar[] = {
        "init", "upstart", "cron", "crond", "rsyslogd", "syslogd", "auditd", "acpid",
        "atd", "dbus-daemon", "dbus-broker", "polkitd", "udisksd", "upowerd",
        "accounts-daemon", "rtkit-daemon", "colord", "avahi-daemon", "NetworkManager",
        "wpa_supplicant", "dhclient", "ModemManager", "bluetoothd", "cupsd", "sshd",
        "login", "agetty", "getty", "sudo", "su", "pkexec",
        "X", "Xorg", "Xwayland", "cinnamon", "cinnamon-sessio", "cinnamon-launch",
        "cinnamon-screen", "nemo-desktop", "muffin", "gnome-shell", "gnome-session-b",
        "gnome-terminal-", "mutter", "kwin_x11", "kwin_wayland", "plasmashell",
        "xfwm4", "xfdesktop", "xfce4-session", "xfce4-panel", "xfce4-terminal",
        "mate-session", "marco", "mate-terminal", "sway", "wayfire", "weston",
        "hyprland", "i3", "lightdm", "gdm", "gdm3", "gdm-session-wor", "sddm", "lxdm",
        "xdg-desktop-por", "at-spi-bus-laun", "at-spi2-registr", "ibus-daemon",
        "fcitx", "fcitx5", "tmux: server", "screen", "konsole", "alacritty", "kitty",
        "tilix", "terminator", "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio",
        "vmtoolsd", "vmware-user", "vmware-vmblock-", "qemu-ga", "spice-vdagent",
        "spice-vdagentd"
    };

    if (ad == NULL || ad[0] == '\0') return 0;
    if (strncmp(ad, "systemd", 7) == 0 || strncmp(ad, "VBox", 4) == 0) return 1;
    for (size_t i = 0; i < sizeof(korunanlar) / sizeof(korunanlar[0]); i++) {
        if (strcmp(ad, korunanlar[i]) == 0) return 1;
    }
    return 0;
}

int hedef_pid_dogrula(pid_t pid, const pid_t *ata_pidler, int ata_sayisi,
                      char *ad_cikti, size_t ad_boyut) {
    pid_t tgid = 0;
    char durum = '?', tgid_ad[64] = "";

    if (pid_listede_mi(ata_pidler, ata_sayisi, pid)) {
        fprintf(stderr, "Hata: PID %d kendi sureciniz veya ata sureciniz oldugu icin engellendi.\n", (int)pid);
        return -1;
    }
    if (!surec_durum_oku(pid, NULL, &tgid, &durum)) {
        fprintf(stderr, "Hata: PID %d bulunamadi (surec calismiyor olabilir).\n", (int)pid);
        return -1;
    }
    if (tgid > 0 && pid_listede_mi(ata_pidler, ata_sayisi, tgid)) {
        fprintf(stderr, "Hata: PID %d ata sureclere ait bir is parcacigi oldugu icin engellendi.\n", (int)pid);
        return -1;
    }
    if (durum == 'Z' || durum == 't' || durum == 'T') {
        const char *sebep = (durum == 'Z') ? "zombi" : (durum == 't' ? "baska izleyici altinda" : "durdurulmus");
        fprintf(stderr, "Hata: PID %d su an %s durumda oldugu icin izlenemez.\n", (int)pid, sebep);
        return -1;
    }
    if (!kullanici_sureci_mi((tgid > 0) ? tgid : pid)) {
        fprintf(stderr, "Hata: PID %d cekirdek is parcacigi (kernel thread) oldugu icin izlenemez.\n", (int)pid);
        return -1;
    }

    if (tgid > 0 && tgid != pid) {
        surec_adi_oku(tgid, 0, tgid_ad, sizeof(tgid_ad));
        if (!surec_adi_oku(tgid, pid, ad_cikti, ad_boyut)) surec_adi_oku(pid, 0, ad_cikti, ad_boyut);
    } else {
        surec_adi_oku(pid, 0, ad_cikti, ad_boyut);
    }

    if (kritik_sistem_sureci_mi(ad_cikti) || kritik_sistem_sureci_mi(tgid_ad)) {
        fprintf(stderr, "Hata: PID %d (%s) kritik sistem/masaustu/VM sureci oldugu icin engellendi.\n",
                (int)pid, kritik_sistem_sureci_mi(ad_cikti) ? ad_cikti : tgid_ad);
        return -1;
    }
    return 0;
}

#endif /* __linux__ */
