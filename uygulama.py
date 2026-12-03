"""
Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması
Dosya: uygulama.py
Açıklama: Gerçek bir kullanıcı uygulamasını taklit etmek için en sık kullanılan
          sistem çağrıları (read, write, open, close, stat, listdir, getpid vb.)
          arasından ağırlıklı ve rastgele seçimler yaparak işlem üretir.

Kullanım:
  python uygulama.py
  python uygulama.py --surekli   (Ctrl+C ile durdurulana kadar sürekli çalışır)
"""

import os
import random
import signal
import sys
import time


def ortami_hazirla(klasor, veri_dosyasi):
    """Geçici çalışma klasörünü ve başlangıç veri dosyasını oluşturur."""
    if not os.path.exists(klasor):
        os.mkdir(klasor)

    fd = os.open(veri_dosyasi, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    try:
        os.write(fd, b"Baslangic sistem kaydi - durum: aktif\n")
    finally:
        os.close(fd)


def islem_dosya_oku(klasor, veri_dosyasi):
    """Dosyayı açar, konumlanır, okur ve kapatır (open, lseek, read, close)."""
    fd = os.open(veri_dosyasi, os.O_RDONLY)
    try:
        okuma_sayisi = random.randint(1, 2)
        toplam_bayt = 0
        for _ in range(okuma_sayisi):
            os.lseek(fd, 0, os.SEEK_SET)
            veri = os.read(fd, 128)
            toplam_bayt += len(veri)
    finally:
        os.close(fd)
    return f"Dosya okundu ({okuma_sayisi} kez, {toplam_bayt} bayt)"


def islem_dosya_yaz(klasor, veri_dosyasi):
    """Dosyayı açar, rastgele satırlar yazar ve kapatır (open, write, close)."""
    fd = os.open(veri_dosyasi, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        yazma_sayisi = random.randint(1, 3)
        for i in range(yazma_sayisi):
            metin = f"Kayit #{i + 1}: rastgele veri={random.randint(1000, 9999)}\n"
            os.write(fd, metin.encode("utf-8"))
    finally:
        os.close(fd)
    return f"Dosyaya {yazma_sayisi} satir yazildi"


def islem_dosya_bilgisi(klasor, veri_dosyasi):
    """Dosyanın boyut ve meta verilerini sorgular (stat)."""
    bilgi = os.stat(veri_dosyasi)
    return f"Dosya bilgisi alindi ({bilgi.st_size} bayt)"


def islem_dizin_listele(klasor, veri_dosyasi):
    """Çalışma dizinini ve klasör içeriğini okur (listdir, getcwd)."""
    dizin = os.getcwd()
    dosyalar = os.listdir(klasor)
    return f"Dizin listelendi ({len(dosyalar)} oge, {os.path.basename(dizin)})"


def islem_surec_bilgisi(klasor, veri_dosyasi):
    """Çalışan sürecin kimlik numarasını sorgular (getpid)."""
    pid = os.getpid()
    return f"Surec kimligi sorgulandi (PID: {pid})"


def islem_gecici_dosya(klasor, veri_dosyasi):
    """Geçici dosya oluşturur, yeniden adlandırır ve siler (open, write, close, rename, remove)."""
    ilk_ad = os.path.join(klasor, f"gecici_{random.randint(1000, 9999)}.tmp")
    yeni_ad = os.path.join(klasor, f"arsiv_{random.randint(1000, 9999)}.tmp")

    fd = os.open(ilk_ad, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    try:
        os.write(fd, b"Gecici islem verisi\n")
    finally:
        os.close(fd)

    os.rename(ilk_ad, yeni_ad)
    os.remove(yeni_ad)
    return "Gecici dosya olusturuldu, tasindi ve silindi"


def islem_alt_klasor(klasor, veri_dosyasi):
    """Alt klasör oluşturur, listeler ve siler (mkdir, listdir, rmdir)."""
    alt_klasor = os.path.join(klasor, f"alt_{random.randint(1000, 9999)}")
    os.mkdir(alt_klasor)
    try:
        os.listdir(alt_klasor)
    finally:
        if os.path.exists(alt_klasor):
            os.rmdir(alt_klasor)
    return "Alt klasor olusturuldu, listelendi ve silindi"


def islem_eksik_dosya_hatasi(klasor, veri_dosyasi):
    """Var olmayan dosyaya erişim deneyerek hata durumu üretir (stat -> HATA)."""
    olmayan_dosya = os.path.join(klasor, f"olmayan_{random.randint(100, 999)}.txt")
    try:
        os.stat(olmayan_dosya)
    except OSError:
        return f"Beklenen dosya bulunamadi hatasi ({os.path.basename(olmayan_dosya)})"
    return "Dosya sorgulandi"


# Gerçekçi kullanım sıklığına göre ağırlıklandırılmış sistem çağrısı işlemleri (Toplam = 100)
ISLEM_SECENEKLERI = [
    islem_dosya_oku,
    islem_dosya_yaz,
    islem_dosya_bilgisi,
    islem_dizin_listele,
    islem_surec_bilgisi,
    islem_gecici_dosya,
    islem_alt_klasor,
    islem_eksik_dosya_hatasi,
]
ISLEM_AGIRLIKLARI = [28, 24, 18, 10, 6, 6, 4, 4]


def rastgele_islem_yap(klasor, veri_dosyasi):
    """Ağırlıklı rastgele bir işlem seçip çalıştırır."""
    secilen_islem = random.choices(ISLEM_SECENEKLERI, weights=ISLEM_AGIRLIKLARI, k=1)[0]
    ozet = secilen_islem(klasor, veri_dosyasi)
    print(f"[Uygulama] {ozet}")


def ortami_temizle(klasor):
    """Geçici çalışma alanındaki tüm dosya ve alt klasörleri temizler."""
    if not os.path.exists(klasor):
        return

    for ad in os.listdir(klasor):
        yol = os.path.join(klasor, ad)
        try:
            if os.path.isdir(yol):
                ortami_temizle(yol)
            else:
                os.remove(yol)
        except OSError:
            pass

    try:
        os.rmdir(klasor)
    except OSError:
        pass


def _sigterm_yakala(sinyal_no, cerceve):
    """Arka planda SIGTERM ile durdurulunca temizlik bloğunun çalışmasını sağlar."""
    raise SystemExit(0)


def main():
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _sigterm_yakala)

    surekli_mod = "--surekli" in sys.argv[1:]
    calisma_klasoru = "ornek_calisma_alani"
    veri_dosyasi = os.path.join(calisma_klasoru, "veri.txt")

    ortami_hazirla(calisma_klasoru, veri_dosyasi)
    try:
        if not surekli_mod:
            islem_sayisi = random.randint(12, 18)
            print(f"[Uygulama] {islem_sayisi} adet rastgele sistem cagrisi senaryosu baslatiliyor...")
            for _ in range(islem_sayisi):
                rastgele_islem_yap(calisma_klasoru, veri_dosyasi)
                time.sleep(random.uniform(0.03, 0.12))
            print("[Uygulama] Islem tamamlandi.")
            return

        print("[Uygulama] Surekli rastgele izleme modu baslatildi (durdurmak icin Ctrl+C)...")
        adim = 1
        while True:
            print(f"\n[Uygulama] --- Adim {adim} ---")
            rastgele_islem_yap(calisma_klasoru, veri_dosyasi)
            adim += 1
            time.sleep(random.uniform(0.3, 1.0))
    except KeyboardInterrupt:
        print("\n[Uygulama] Kullanici tarafindan durduruldu.")
    finally:
        ortami_temizle(calisma_klasoru)


if __name__ == "__main__":
    main()
