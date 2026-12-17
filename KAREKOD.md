# KAREKOD ONE

Karekod Bilişim'in müşterilerine verdiği uzak destek uygulaması. [RustDesk](https://github.com/rustdesk/rustdesk)
1.5.5 tabanlıdır ve AGPL-3.0 lisansıyla dağıtılır (bkz. `LICENCE`). Bu depo, değiştirilmiş kaynak
kodun tamamını içerir.

## Upstream'e göre farklar

| Dosya | Değişiklik |
|---|---|
| `src/common.rs` | `apply_karekod_builtin_settings()`: uygulama adı `KAREKOD-ONE`, yalnızca gelen bağlantı modu (arayüzde sadece ID ve şifre), ID/relay sunucusu ve sunucu açık anahtarı gömülü. Her başlangıçta `load_custom_client()` içinden uygulanır. |
| `flutter/windows/runner/Runner.rc`, `Cargo.toml`, `libs/portable/Cargo.toml` | Windows dosya bilgilerinde ürün adı "KAREKOD ONE". |
| `res/*.ico`, `res/*.png`, `flutter/assets/icon.*`, `flutter/assets/logo.png`, `flutter/windows/runner/resources/app_icon.ico` | Karekod simgeleri, `karekod/marka/olustur.py` ile üretilir. |
| `src/karekod.rs`, `src/flutter_ffi.rs`, `src/lib.rs`, `flutter/lib/desktop/widgets/karekod_kayit.dart`, `flutter/lib/desktop/pages/desktop_home_page.dart`, `flutter/lib/web/bridge.dart` | İlk açılışta kayıt ekranı (şube kodu, şube şifresi, bilgisayar adı). Kayıt servisine HTTPS ile gönderir (yalnızca gömülü CA'ya güvenilir), dönen PSK ile salt izleme yapan Zabbix Agent 2'yi tek UAC onayıyla kurar (`DenyKey=system.run[*]`). `KAYIT_URL` boşken ekran gösterilmez. |
| `.github/workflows/karekod-build.yml` | Windows x64 derlemesi (portable EXE + MSI), `v*` etiketinde GitHub Releases'e yayın. Upstream'in diğer CI iş akışları kaldırıldı. |

Uygulama içindeki metinlerde "RustDesk" kelimesi çalışma anında uygulama adıyla değiştirilir (`src/lang.rs`).
Lisans ve telif bildirimleri (LICENCE, Windows dosya bilgisindeki LegalCopyright) AGPL gereği korunur.

## Gömülü sunucu

- ID ve relay sunucusu: `78.187.32.82` (FortiGate VIP → 192.168.1.152, portlar 21115-21117/tcp, 21116/udp)
- Sunucu açık anahtarı: `t2J4X1G22fwYikoltJO+zJtojvIhD3eBgAQWqNyqaW4=`

Bu ikisi gizli değildir. Sunucunun gizli anahtarı (`id_ed25519`) yalnızca sunucuda durur ve bu depoya girmez.

## Panelden kalıcı şifre

Kayıt yanıtındaki `rustdesk_sifre` + `sifre_surum`, RustDesk kalıcı şifresi olarak
servise (IPC) uygulanır; doğrulama `use-both-passwords` (tek kullanımlık şifre de geçerli,
bağlantı uyarısı açık kalır). Uygulama açılışta ve 5 dakikada bir
`POST /kayit/api/cihaz/ayar` (Bearer cihaz_token, `{"uygulanan_surum": n}`) çağırır;
sürüm büyükse yeni şifreyi uygular. 401 → yerel kayıt silinir, kayıt ekranı yeniden açılır
(src/karekod.rs `baslat`, flutter `karekodBaslat`).

Ajan onarımı: Windows servisi (SYSTEM, `--server`) 5 dakikada bir
`%ProgramData%\KAREKOD-ONE\cihaz.json` içindeki token ile `/ayar`'ı `{}` gövdesiyle
çağırır; yanıttaki `psk_identity`/`psk`/`zabbix_sunucu` ajan conf'u veya `karekod.psk` ile
uyuşmuyorsa düzeltip "Zabbix Agent 2"yi yeniden başlatır (`ajan_onarim_baslat`).
Kurulum betiği de yeniden kayıtta (msiexec 1638) conf'u her durumda yeniden yazar.

## Logo değiştirme

Kare bir PNG ile (tercihen 1024×1024):

```bash
python3 karekod/marka/olustur.py yol/logo.png
```

Argüman verilmezse geçici "K" simgesi üretilir.

## Sürüm yayınlama

1. `main` dalına birleştir.
2. Etiket at: `git tag v1.5.5-k1 && git push origin v1.5.5-k1`.
3. Actions derlemesi bitince sürüm sayfasında `KAREKOD-ONE-1.5.5-x86_64.exe`, `.msi` ve `SHA256SUMS.txt` yer alır.

Derlemeler imzasızdır, bu yüzden Windows SmartScreen ilk çalıştırmada uyarı gösterebilir. Bir kod imzalama
sertifikası alınırsa iş akışına imzalama adımı eklenebilir.

## Upstream güncellemesi

Yeni bir RustDesk sürümü çıktığında, o etiketteki kaynak bu depoya yeni bir "upstream" commit'i olarak alınır
ve yukarıdaki tablodaki değişiklikler yeniden uygulanır. `karekod-build.yml` içindeki `VERSION`, vcpkg ve
Flutter değerleri upstream'in `flutter-build.yml` dosyasıyla eşitlenir.

## Planlanan

- Uygulama içi otomatik güncelleme: bu deponun GitHub sürümlerinden. RustDesk'in güncelleyicisi özel
  istemcilerde kapalıdır, bu yüzden ayrı bir adım olarak eklenecek.
- Kayıt servisi adresi, CA sertifikası ve Agent MSI adresi/özeti `src/karekod.rs` sabitlerine girilecek.
- RMM özellikleri (sürücü, yazıcı, güncelleme yönetimi), kademeli olarak.

## Karekod DESTEK'ten geçiş

KAREKOD ONE iç adı `KAREKOD-ONE` olduğundan kurulum klasörü, servis, yapılandırma ve
`%ProgramData%` klasörü eskisinden (`KarekodDESTEK`) ayrıdır; RustDesk ID'si de yeniden üretilir.
Eski test kurulumlarında: önce "Karekod DESTEK" kaldırılır, sonra KAREKOD ONE kurulup bilgisayar
yeniden kaydedilir (panelde yeni `PC-<ID>` oluşur, eskisi silinebilir). Zabbix Agent 2 yerinde kalır,
kurulum betiği ayarlarını yeni PSK ile yeniden yazar.
