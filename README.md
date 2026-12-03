# Sistem Çağrılarını (System Calls) İzleme ve Kayıt Alma Uygulaması

Bu proje, Linux işletim sisteminde (`ptrace` ve `/proc` üzerinden) çalışan kullanıcı süreçlerinin **ve tüm alt süreçlerinin / iş parçacıklarının** (`fork`, `vfork`, `clone`, `/proc/<pid>/task`) yaptığı gerçek çekirdek sistem çağrılarını canlı olarak izlemek, süreç ve alt süreç başlıklarıyla log dosyasına kaydetmek ve analiz etmek amacıyla geliştirilmiştir.

## Klasör ve Dosya Yapısı

```text
SystemCallsWatchingAndLogging/
├── Makefile                 # Linux/WSL üzerinde C izleyicisini derlemek için (make / make clean)
├── src/
│   ├── tracer.h             # Ortak sabitler, veri yapıları ve fonksiyon bildirimleri
│   ├── main.c               # Program giriş noktası, komut satırı parametreleri ve ana tur döngüsü
│   ├── yardimci.c           # Sinyal yönetimi, zaman ölçümü ve x86_64 sistem çağrısı isim tablosu
│   ├── proc_guvenlik.c      # /proc okuma, kritik sistem süreci koruması ve hedef PID doğrulama
│   ├── log_yazici.c         # Log dosyası açma, süreç başlığı/kayıt yazma ve fsync'li güvenli kapatma
│   ├── surec_tarama.c       # Süreç listesi, PTRACE_SEIZE bağlanma, /proc tarama ve güvenli ayrılma
│   └── cagri_izleme.c       # Sistem çağrısı giriş/çıkış okuma ve ptrace olay izleme döngüsü
├── log_analyzer.py          # Log dosyalarını gruplu veya filtreli analiz eden araç (Python)
├── uygulama.py              # İsteğe bağlı test hedefi olarak rastgele sistem çağrısı üreten uygulama
├── logs/
│   └── <surec>_<pid>_syscalls.log  # -p <PID> ile izlenen her hedef sürecin ve alt süreçlerinin logu
└── README.md                # Proje kullanım kılavuzu
```

## Kullanım Adımları (Linux / WSL)

### 1. C İzleyicisini Derleme

`Makefile` ile tek komutla derleyebilirsiniz:

```bash
make
```

Temizlemek için `make clean` kullanabilirsiniz. İsterseniz doğrudan `gcc` ile de derlenebilir:

```bash
gcc -Wall -Wextra src/*.c -o syscall_tracer
```

### 2. Sistem Çağrılarını ve Alt Süreçleri İzleme

> `ptrace` ile çalışan dış süreçlere bağlanmak için Linux'ta `sudo` (root) yetkisi gerekir. İşletim sistemini ve sanal makineyi dondurmamak için **`-p` parametresi zorunludur**; ayrıca kritik sistem, masaüstü (`Xorg`, `cinnamon`, `gnome-shell`, `systemd*`, `dbus-daemon` vb.), terminal ve sanal makine (`VBox*`, `vmtoolsd`) süreçlerinin izlenmesi otomatik olarak engellenir.

Bir veya **birden fazla** süreci PID numarası (`-p`) ile ve onların oluşturduğu tüm alt süreç / iş parçacıklarını istenen tur sayısı kadar (`-t`) veya `-t 0` (veya `-t` vermeden) `Ctrl+C`'ye kadar sürekli izleyebilirsiniz. Her hedef PID için ayrı `logs/<surec>_<pid>_syscalls.log` dosyası oluşturulur:

```bash
# Önce izlemek istediğiniz süreçlerin PID numaralarını öğrenin (ör. top, chrome)
pgrep -a top
pgrep -a chrome

# Tek uygulama izleme:
sudo ./syscall_tracer -p 4747               # Ctrl+C'ye kadar -> logs/top_4747_syscalls.log
sudo ./syscall_tracer -t 1 -p 4747          # 1 tur           -> logs/top_4747_syscalls.log

# Birden fazla uygulamayı aynı anda izleme (üç yazım da desteklenir):
sudo ./syscall_tracer -t 0 -p 4747 2089     # Boşlukla ayrılmış
sudo ./syscall_tracer -t 1 -p 4747 -p 2089  # Birden fazla -p ile
sudo ./syscall_tracer -t 3 -p 4747,2089     # Virgülle ayrılmış
```

> **Güvenli Kapatma (`Ctrl+C` / `SIGTERM` / `SIGHUP`):** Durdurma sinyali geldiğinde izleyici aniden sonlanmaz; o an çekirdekte yürüyen yarım kalmış çağrıların bitmesi için kısa bir süre (200 ms) bekleyip kayıtları tamamlar, hala bloklu bekleyen çağrıları `# [DEVAM EDEN CAGRI]` notuyla işaretler, bağlı tüm süreçlerden güvenle ayrılır ve tüm log dosyalarını `fflush` + `fsync` ile diske kesin olarak kaydedip kapatır.

Örnek test uygulaması olarak `uygulama.py` betiğini arka planda başlatıp PID'i (`$!`) ile doğrudan izleyebilirsiniz:

```bash
python3 uygulama.py --surekli &
sudo ./syscall_tracer -t 0 -p $!            # -> logs/python3_<pid>_syscalls.log (Ctrl+C ile guvenli cikis)
```

### 3. Log Dosyalarını Analiz Etme

Hiç parametre verilmezse `logs/` klasöründeki tüm log dosyalarını dosya adına göre gruplayarak analiz eder ve sonunda karşılaştırma tablosu sunar:

```bash
python3 log_analyzer.py
```

Yalnızca belirli log dosyalarını analiz etmek için aralarına **boşluk** koyarak dosya adlarını, kısa adlarını veya PID numaralarını verebilirsiniz (tırnak veya `|` gerekmez):

```bash
python3 log_analyzer.py top_4747_syscalls.log chrome_2089_syscalls.log
python3 log_analyzer.py top_4747 chrome_2089
python3 log_analyzer.py 4747 2089
```

## `log_analyzer.py` Analiz Başlıkları

1. **Genel Özet:** Log dosyası boyutu, uygulamalar, PID listesi, ana/alt süreç çağrı sayıları ve başarı oranı.
2. **Süreç ve Alt Süreç Dağılımı:** Ana süreç ve bağlı alt süreçlerin (ad ve ID ile) çağrı adedi, üst PID ve hata sayısı.
3. **İşletim Sistemi Kategorilerine Göre Dağılım:** Çağrıların *Dosya Yönetimi*, *Dizin ve Bilgi*, *Süreç ve Zaman*, *Bellek Yönetimi* ve *Ağ ve Olay* kategorilerine dağılımı.
4. **Frekans ve Performans (Süre) Analizi:** Her çağrının adedi, yüzdesi, ortalama süresi (`ms`) ve en yavaş tek çağrı.
5. **Hata Analizi:** `HATA` durumundaki çağrıların süreç türü (`[ANA]`/`[ALT]`), adı/ID'si, zaman damgası ve süresiyle listelenmesi.
6. **Kaynak Tutarlılık Kontrolü (`open/openat` vs `close`):** Açılan ve kapanan dosya sayılarının karşılaştırılması.

## Örnek Log Formatı (`logs/<surec>_<pid>_syscalls.log`)

İzleyici, her ana süreç ve alt süreç değişiminde loga başlık satırı ekler (adı olmayan alt süreçlerde yalnızca ID ve üst PID yazılır):

```text
# === [ANA SUREC] python3 (ID: 5218) ===
2026-11-28 14:20:02.210 | PID: 5218 | TUR: ANA | UST_PID: - | UYGULAMA: python3 | CAGRI: openat | SURE_MS: 0.310 | DURUM: BASARILI

# === [ALT SUREC] ls (ID: 5240 | UST_PID: 5218) ===
2026-11-28 14:20:02.250 | PID: 5240 | TUR: ALT | UST_PID: 5218 | UYGULAMA: ls | CAGRI: getdents64 | SURE_MS: 0.120 | DURUM: BASARILI

# === [ALT SUREC] ID: 5245 (UST_PID: 5218) ===
2026-11-28 14:20:02.290 | PID: 5245 | TUR: ALT | UST_PID: 5218 | UYGULAMA: - | CAGRI: futex | SURE_MS: 0.045 | DURUM: BASARILI
```
