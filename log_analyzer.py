"""
Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
Dosya: log_analyzer.py
Açıklama: 'logs/' klasöründeki log dosyalarını analiz eder.
          - Parametre verilmezse 'logs/' içindeki tüm log dosyalarını dosya adına
            göre gruplu şekilde analiz eder ve karşılaştırma tablosu sunar.
          - Boşlukla ayrılmış dosya adı veya süreç adı verilirse yalnızca
            seçilen log dosyalarını analiz eder (tırnak veya '|' gerekmez).

Kullanım:
  python3 log_analyzer.py
  python3 log_analyzer.py uygulama.exe_syscalls.log python3_syscalls.log
  python3 log_analyzer.py uygulama.exe python3
"""

import os
import sys
from collections import Counter, defaultdict
from datetime import datetime

LOG_KLASORU = "logs"

KATEGORI_SOZLUGU = {
    "Dosya Yonetimi": {
        "open", "openat", "read", "pread64", "readv",
        "write", "pwrite64", "writev", "close", "lseek",
        "remove", "unlink", "unlinkat", "rename", "renameat", "renameat2",
        "replace", "truncate", "fsync", "fcntl", "ioctl",
        "dup", "dup2", "dup3", "pipe", "pipe2",
    },
    "Dizin ve Bilgi": {
        "mkdir", "mkdirat", "rmdir", "listdir", "scandir", "getdents", "getdents64",
        "stat", "lstat", "fstat", "newfstatat", "statx", "utimensat",
        "getcwd", "chdir", "access", "faccessat", "faccessat2", "readlink", "readlinkat",
        "inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
    },
    "Surec ve Zaman": {
        "getpid", "getppid", "gettid", "getuid", "getgid", "geteuid", "getegid",
        "fork", "clone", "clone3", "execve", "system", "kill", "waitpid", "wait4",
        "exit", "exit_group", "nanosleep", "clock_nanosleep", "clock_gettime",
        "futex", "restart_syscall", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
        "sched_yield", "getrandom", "set_robust_list", "rseq", "arch_prctl", "prlimit64", "uname",
    },
    "Bellek Yonetimi": {
        "mmap", "mprotect", "munmap", "brk", "madvise", "mremap",
    },
    "Ag ve Olay": {
        "socket", "connect", "accept", "accept4", "sendto", "recvfrom", "sendmsg", "recvmsg",
        "poll", "ppoll", "select", "pselect6",
        "epoll_wait", "epoll_pwait", "epoll_ctl", "epoll_create1",
    },
}

MAX_HATA_ORNEK = 20


def kategori_bul(cagri_adi):
    """Sistem çağrısının işletim sistemi kategorisini döndürür."""
    for kategori, cagrilar in KATEGORI_SOZLUGU.items():
        if cagri_adi in cagrilar:
            return kategori
    return "Diger"


def zaman_coz(zaman_metni):
    """Milisaniyeli veya saniyeli zaman damgasını datetime nesnesine çevirir."""
    for format_sablonu in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(zaman_metni, format_sablonu)
        except ValueError:
            continue
    return None


def surec_etiketi(uygulama, pid):
    """Adı varsa 'ad (ID: pid)', yoksa 'ID: pid' şeklinde süreç etiketi döndürür."""
    if uygulama and uygulama not in {"-", "Bilinmiyor"}:
        return f"{uygulama} (ID: {pid})"
    return f"ID: {pid}"


def pid_sira_anahtari(pid_metni):
    """PID değerlerini metin yerine sayısal sırayla sıralamak için anahtar döndürür."""
    if pid_metni.isdigit():
        return (0, int(pid_metni), "")
    return (1, 0, pid_metni)


def dosya_yolu_coz(isim):
    """Verilen dosya adını, kısa adını veya PID numarasını mevcut log dosyası yoluna çözümler."""
    temiz = isim.strip()
    if not temiz:
        return None

    adaylar = [
        temiz,
        os.path.join(LOG_KLASORU, temiz),
        os.path.join(LOG_KLASORU, f"{temiz}_syscalls.log"),
        os.path.join(LOG_KLASORU, f"pid_{temiz}_syscalls.log"),
        os.path.join(LOG_KLASORU, f"{temiz}.log"),
    ]
    for aday in adaylar:
        if os.path.isfile(aday):
            return aday

    # Sadece PID (ör. 4747) verildiyse logs/<surec>_4747_syscalls.log dosyasını bul
    if temiz.isdigit() and os.path.isdir(LOG_KLASORU):
        sonek = f"_{temiz}_syscalls.log"
        for ad in sorted(os.listdir(LOG_KLASORU)):
            yol = os.path.join(LOG_KLASORU, ad)
            if os.path.isfile(yol) and ad.endswith(sonek):
                return yol
    return None


def hedef_dosyalari_bul(argumanlar):
    """Parametre verilmediyse logs/ altındaki tüm .log dosyalarını, verildiyse eşleşenleri döndürür."""
    if not argumanlar:
        if not os.path.isdir(LOG_KLASORU):
            return []
        dosyalar = []
        for ad in sorted(os.listdir(LOG_KLASORU)):
            yol = os.path.join(LOG_KLASORU, ad)
            if os.path.isfile(yol) and ad.endswith(".log"):
                dosyalar.append(yol)
        return dosyalar

    bulunanlar = []
    eklenenler = set()
    for arg in argumanlar:
        temiz = arg.strip()
        if not temiz:
            continue
        cozulen = dosya_yolu_coz(temiz)
        if cozulen is None:
            print(f"Uyari: '{temiz}' log dosyasi bulunamadi.")
            continue
        norm = os.path.normpath(cozulen)
        if norm not in eklenenler:
            eklenenler.add(norm)
            bulunanlar.append(cozulen)

    return bulunanlar


def kayitlari_oku(dosya_yolu):
    """Log dosyasındaki geçerli satırları (# başlık satırlarını atlayarak) ayrıştırır."""
    kayitlar = []

    with open(dosya_yolu, "r", encoding="utf-8") as dosya:
        for satir in dosya:
            satir = satir.strip()
            if not satir or satir.startswith("#") or "|" not in satir:
                continue

            parcalar = [p.strip() for p in satir.split("|")]
            if len(parcalar) < 4:
                continue

            zaman_str = parcalar[0]
            alanlar = {}
            for parca in parcalar[1:]:
                if ":" in parca:
                    anahtar, deger = parca.split(":", 1)
                    alanlar[anahtar.strip()] = deger.strip()

            cagri = alanlar.get("CAGRI", "")
            durum = alanlar.get("DURUM", "")
            if not cagri or not durum:
                continue

            try:
                sure_ms = float(alanlar.get("SURE_MS", "0"))
            except ValueError:
                sure_ms = 0.0

            kayitlar.append({
                "zaman_str": zaman_str,
                "zaman_dt": zaman_coz(zaman_str),
                "pid": alanlar.get("PID", "?"),
                "tur": alanlar.get("TUR", "ANA"),
                "ust_pid": alanlar.get("UST_PID", "-"),
                "uygulama": alanlar.get("UYGULAMA", "-"),
                "cagri": cagri,
                "sure_ms": sure_ms,
                "durum": durum,
                "kategori": kategori_bul(cagri),
            })

    return kayitlar


def rapor_yazdir(dosya_yolu, kayitlar):
    """Tek bir log dosyası için 6 bölümlü raporu yazdırır ve özet sözlük döndürür."""
    dosya_adi = os.path.basename(dosya_yolu)
    dosya_boyutu = os.stat(dosya_yolu).st_size
    toplam_cagri = len(kayitlar)
    pidler = sorted({k["pid"] for k in kayitlar}, key=pid_sira_anahtari)
    uygulama_adlari = sorted({k["uygulama"] for k in kayitlar if k["uygulama"] not in {"-", "Bilinmiyor"}})

    ana_kayitlar = [k for k in kayitlar if k["tur"] == "ANA"]
    alt_kayitlar = [k for k in kayitlar if k["tur"] == "ALT"]
    ana_pidler = {k["pid"] for k in ana_kayitlar}
    alt_pidler = {k["pid"] for k in alt_kayitlar}

    basarili_sayisi = sum(1 for k in kayitlar if k["durum"].startswith("BASARILI"))
    hatali_kayitlar = [k for k in kayitlar if not k["durum"].startswith("BASARILI")]
    hatali_sayisi = len(hatali_kayitlar)
    basari_orani = (basarili_sayisi / toplam_cagri) * 100

    zamanli_kayitlar = [k for k in kayitlar if k["zaman_dt"] is not None]
    if zamanli_kayitlar:
        ilk_kayit = min(zamanli_kayitlar, key=lambda k: k["zaman_dt"])
        son_kayit = max(zamanli_kayitlar, key=lambda k: k["zaman_dt"])
        izleme_ms = (son_kayit["zaman_dt"] - ilk_kayit["zaman_dt"]).total_seconds() * 1000
        zaman_araligi_str = f"{ilk_kayit['zaman_str']} -> {son_kayit['zaman_str']}"
        izleme_suresi_str = f"{izleme_ms / 1000:.3f} sn ({izleme_ms:.1f} ms)"
    else:
        zaman_araligi_str = f"{kayitlar[0]['zaman_str']} -> {kayitlar[-1]['zaman_str']}"
        izleme_suresi_str = "Hesaplanamadi"

    print("=" * 78)
    print(f"DOSYA: {dosya_adi} ({dosya_yolu})")
    print("=" * 78)

    # 1. Genel Özet
    print("=== 1. GENEL OZET ===")
    print(f"Log Dosyasi           : {dosya_yolu} ({dosya_boyutu} bayt)")
    print(f"Izlenen Uygulamalar   : {', '.join(uygulama_adlari) if uygulama_adlari else 'Adsiz Surec'}")
    print(f"Izlenen Surec (PID)   : {', '.join(pidler)}")
    print(
        f"Ana / Alt Surec Cagri : {len(ana_kayitlar)} Ana Surec ({len(ana_pidler)} PID), "
        f"{len(alt_kayitlar)} Alt Surec ({len(alt_pidler)} PID)"
    )
    print(f"Zaman Araligi         : {zaman_araligi_str}")
    print(f"Toplam Izleme Suresi  : {izleme_suresi_str}")
    print(f"Toplam Sistem Cagrisi : {toplam_cagri}")
    print(f"Basarili / Hatali     : {basarili_sayisi} Basarili, {hatali_sayisi} Hatali (Basari: %{basari_orani:.1f})")

    # 2. Süreç ve Alt Süreç Dağılımı
    surec_sayaci = Counter((k["tur"], k["pid"], k["ust_pid"], k["uygulama"]) for k in kayitlar)
    surec_hatalari = Counter((k["tur"], k["pid"], k["ust_pid"], k["uygulama"]) for k in hatali_kayitlar)
    sirali_surecler = sorted(
        surec_sayaci.items(),
        key=lambda oge: (0 if oge[0][0] == "ANA" else 1, -oge[1], pid_sira_anahtari(oge[0][1])),
    )

    print("\n=== 2. SUREC VE ALT SUREC DAGILIMI ===")
    print(f"{'Tur':<6} {'Surec (Ad / ID)':<24} {'Ust PID':<9} {'Adet':<6} {'Oran':<9} {'Hata':<6} {'Grafik'}")
    print("-" * 78)
    for anahtar, adet in sirali_surecler:
        tur, pid, ust_pid, uygulama = anahtar
        etiket = surec_etiketi(uygulama, pid)
        yuzde = (adet / toplam_cagri) * 100
        hata_adet = surec_hatalari.get(anahtar, 0)
        cubuk = "#" * max(1, int(yuzde / 5))
        print(f"{tur:<6} {etiket:<24} {ust_pid:<9} {adet:<6} %{yuzde:<7.1f} {hata_adet:<6} {cubuk}")

    # 3. İşletim Sistemi Kategorilerine Göre Dağılım
    kategori_sayaci = Counter(k["kategori"] for k in kayitlar)
    print("\n=== 3. ISLETIM SISTEMI KATEGORILERINE GORE DAGILIM ===")
    print(f"{'Kategori':<20} {'Adet':<8} {'Oran':<10} {'Grafik'}")
    print("-" * 55)
    kategoriler = ("Dosya Yonetimi", "Dizin ve Bilgi", "Surec ve Zaman", "Bellek Yonetimi", "Ag ve Olay", "Diger")
    for kategori in kategoriler:
        adet = kategori_sayaci.get(kategori, 0)
        if adet == 0 and kategori == "Diger":
            continue
        yuzde = (adet / toplam_cagri) * 100
        cubuk = "#" * max(1, int(yuzde / 5)) if adet > 0 else ""
        print(f"{kategori:<20} {adet:<8} %{yuzde:<8.1f} {cubuk}")

    # 4. Frekans ve Performans (Süre) Tablosu
    cagri_sayaci = Counter()
    cagri_sure_toplami = defaultdict(float)
    for k in kayitlar:
        cagri_sayaci[k["cagri"]] += 1
        cagri_sure_toplami[k["cagri"]] += k["sure_ms"]

    toplam_cagri_suresi = sum(k["sure_ms"] for k in kayitlar)
    ortalama_cagri_suresi = toplam_cagri_suresi / toplam_cagri
    en_cok_cagri, en_cok_adet = cagri_sayaci.most_common(1)[0]
    en_yavas_kayit = max(kayitlar, key=lambda k: k["sure_ms"])
    en_yavas_etiket = surec_etiketi(en_yavas_kayit["uygulama"], en_yavas_kayit["pid"])

    print("\n=== 4. FREKANS VE PERFORMANS (SURE) ANALIZI ===")
    print(f"{'Sistem Cagrisi':<16} {'Kategori':<18} {'Adet':<6} {'Oran':<9} {'Ort.(ms)':<10} {'Grafik'}")
    print("-" * 74)
    for cagri, adet in cagri_sayaci.most_common():
        kategori = kategori_bul(cagri)
        yuzde = (adet / toplam_cagri) * 100
        ort_ms = cagri_sure_toplami[cagri] / adet
        cubuk = "#" * max(1, int(yuzde / 5))
        print(f"{cagri:<16} {kategori:<18} {adet:<6} %{yuzde:<7.1f} {ort_ms:<10.3f} {cubuk}")

    print("-" * 74)
    print(f"En Cok Yapilan Cagri  : {en_cok_cagri} ({en_cok_adet} kez)")
    print(f"Toplam / Ort. Sure    : {toplam_cagri_suresi:.3f} ms / {ortalama_cagri_suresi:.3f} ms")
    print(
        f"En Yavas Tek Cagri    : {en_yavas_kayit['cagri']} "
        f"[{en_yavas_etiket}] "
        f"({en_yavas_kayit['sure_ms']:.3f} ms @ {en_yavas_kayit['zaman_str']})"
    )

    # 5. Hata Analizi
    print("\n=== 5. HATA ANALIZI ===")
    if not hatali_kayitlar:
        print("Hic hatali sistem cagrisi tespit edilmedi.")
    else:
        hata_cagri_sayaci = Counter(k["cagri"] for k in hatali_kayitlar)
        hata_ozeti = ", ".join(f"{ad} ({adet})" for ad, adet in hata_cagri_sayaci.most_common())
        print(f"Toplam {hatali_sayisi} hatali sistem cagrisi bulundu: {hata_ozeti}")

        gosterilecek = hatali_kayitlar if hatali_sayisi <= MAX_HATA_ORNEK + 5 else hatali_kayitlar[:MAX_HATA_ORNEK]
        for k in gosterilecek:
            etiket = surec_etiketi(k["uygulama"], k["pid"])
            print(
                f"  [!] {k['zaman_str']} | [{k['tur']}] {etiket} | "
                f"CAGRI: {k['cagri']} | SURE: {k['sure_ms']:.3f} ms"
            )
        if len(gosterilecek) < hatali_sayisi:
            kalan = hatali_sayisi - len(gosterilecek)
            print(f"  ... ve {kalan} adet daha hatali cagri (tamami log dosyasinda).")

    # 6. Kaynak / Dosya Tutarlılık Kontrolü (open/openat vs close)
    basarili_open = sum(
        1 for k in kayitlar
        if k["cagri"] in {"open", "openat"} and k["durum"].startswith("BASARILI")
    )
    basarili_close = sum(
        1 for k in kayitlar
        if k["cagri"] == "close" and k["durum"].startswith("BASARILI")
    )

    print("\n=== 6. KAYNAK TUTARLILIK KONTROLU (open/openat vs close) ===")
    print(f"Basarili open/openat  : {basarili_open}")
    print(f"Basarili close        : {basarili_close}")
    if basarili_open == basarili_close:
        print("Durum: [OK] Acilan tum dosyalar duzgun sekilde kapatilmis (sizinti yok).")
    elif basarili_open > basarili_close:
        fark = basarili_open - basarili_close
        print(
            f"Durum: [UYARI] {fark} adet kapatilmamis dosya "
            f"(sizinti veya izleme penceresi disinda kapanacak dosya)!"
        )
    else:
        fark = basarili_close - basarili_open
        print(f"Durum: [BILGI] close sayisi open/openat sayisindan {fark} fazla (onceki/hazir dosya taniticisi).")

    return {
        "dosya_adi": dosya_adi,
        "toplam": toplam_cagri,
        "alt_surec_sayisi": len(alt_pidler),
        "basarili": basarili_sayisi,
        "hatali": hatali_sayisi,
        "ort_sure_ms": ortalama_cagri_suresi,
        "en_cok_cagri": f"{en_cok_cagri} ({en_cok_adet})",
    }


def karsilastirma_ozeti_yazdir(dosya_ozetleri):
    """Birden fazla log dosyası analiz edildiğinde dosyalar arası karşılaştırma tablosu basar."""
    ad_genislik = max(27, max(len(o["dosya_adi"]) for o in dosya_ozetleri) + 2)
    tablo_genislik = max(78, ad_genislik + 51)

    print("\n" + "=" * tablo_genislik)
    print("DOSYALAR ARASI KARSILASTIRMA OZETI")
    print("=" * tablo_genislik)
    print(
        f"{'Dosya Adi':<{ad_genislik}} {'Cagri':<6} {'AltID':<6} {'Basari':<9} "
        f"{'Hata':<6} {'Ort.(ms)':<9} {'En Cok Cagri'}"
    )
    print("-" * tablo_genislik)
    for ozet in dosya_ozetleri:
        basari_yuzde = (ozet["basarili"] / ozet["toplam"]) * 100
        print(
            f"{ozet['dosya_adi']:<{ad_genislik}} {ozet['toplam']:<6} {ozet['alt_surec_sayisi']:<6} "
            f"%{basari_yuzde:<8.1f} {ozet['hatali']:<6} "
            f"{ozet['ort_sure_ms']:<9.3f} {ozet['en_cok_cagri']}"
        )


def main():
    hedef_dosyalar = hedef_dosyalari_bul(sys.argv[1:])
    if not hedef_dosyalar:
        print(f"Hata: '{LOG_KLASORU}' klasorunde analiz edilecek log dosyasi bulunamadi.")
        sys.exit(1)

    dosya_ozetleri = []
    for indeks, dosya_yolu in enumerate(hedef_dosyalar):
        kayitlar = kayitlari_oku(dosya_yolu)
        if not kayitlar:
            print(f"Bilgi: '{dosya_yolu}' dosyasinda gecerli kayit bulunamadi, atlaniyor.")
            continue

        if indeks > 0 and dosya_ozetleri:
            print()
        ozet = rapor_yazdir(dosya_yolu, kayitlar)
        dosya_ozetleri.append(ozet)

    if not dosya_ozetleri:
        print("Hicbir log dosyasinda analiz edilecek gecerli kayit bulunamadi.")
        return

    if len(dosya_ozetleri) > 1:
        karsilastirma_ozeti_yazdir(dosya_ozetleri)


if __name__ == "__main__":
    main()
