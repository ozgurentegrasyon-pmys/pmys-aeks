# PMYS Ağ erişim kontrolü

Kayıtlı cihazların ağ erişimini, onay durumunu, kimlik doğrulama kayıtlarını ve RADIUS bağlantısını yönetir. Ağ envanteri için yönetici etkin bir yerel IPv4 ağı seçer. Bir yenilemede en çok 256 adres kapsanır. Cihaz erişilebilirliği ICMP ile, yerel MAC bilgileri işletim sisteminin ARP tablosuyla doğrulanır.

[PMYS 0.1.8](https://github.com/ozgurentegrasyon-pmys/pmys/tree/v0.1.8) · [Docker Hub](https://hub.docker.com/r/cserma/pmys-aeks/tags?name=0.1.8)

## Docker ile kullanım

Modül PMYS ağ geçidi üzerinden çalışır. Oturum açma, ajan kaydı ve modüllerin birlikte başlatılması için [PMYS kurulum yönergesini](https://github.com/ozgurentegrasyon-pmys/pmys) izleyin.

Bu depo kendi başına Docker imajına dönüştürülebilir. Depo kökünde çalıştırın.

```sh
docker build -t pmys-aeks:local .
```

Servis 8000 numaralı bağlantı noktasını kullanır. PostgreSQL ve erişim denetimi için RADIUS gerekir. Üretim yapılandırmasında `SECRET_KEY`, `PMYS_INTERNAL_TOKEN` ve `DATABASE_URL` değerlerini kurulum ortamından sağlayın. Modülün HTTP arabirimini PMYS ağ geçidinin özel ağında tutun.

## Lisans

PMYS uygulama kodu GNU Genel Kamu Lisansı sürüm 3 kapsamındadır. Tam metin [LICENSE](LICENSE) dosyasındadır.

Modülün statik kaynaklarında kullanılan üçüncü taraf bileşenlerin bildirimleri `THIRD_PARTY_NOTICES.txt` dosyasındadır.
