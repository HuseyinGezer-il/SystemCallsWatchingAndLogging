# Sistem Çağrılarını İzleme ve Kayıt Alma Uygulaması - Derleme Dosyası (Linux / WSL)
CC = gcc
CFLAGS = -Wall -Wextra
HEDEF = syscall_tracer
KAYNAKLAR = src/main.c src/yardimci.c src/proc_guvenlik.c src/log_yazici.c \
            src/surec_tarama.c src/cagri_izleme.c
BASLIK = src/tracer.h

.PHONY: all clean

all: $(HEDEF)

$(HEDEF): $(KAYNAKLAR) $(BASLIK)
	$(CC) $(CFLAGS) $(KAYNAKLAR) -o $(HEDEF)

clean:
	rm -f $(HEDEF)
