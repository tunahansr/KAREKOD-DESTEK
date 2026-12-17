//! Karekod DESTEK: şube kodu ve şifresiyle cihaz kaydı, ardından salt izleme yapan
//! Zabbix Agent 2 kurulumu. Ayrıntılar: KAREKOD.md.
use hbb_common::{
    bail,
    config::LocalConfig,
    log,
    serde_json::{json, Value},
    sha2::{Digest, Sha256},
    ResultType,
};

/// Kayıt servisi (sunucudaki karekod-kayit). Sertifikası aşağıdaki CA ile imzalıdır.
/// İkinci adres, dış IP'ye ofis içinden ulaşılamadığında kullanılır.
const KAYIT_URL: &str = "https://78.187.32.82:8443/kayit/api/cihaz";
const KAYIT_URL_LAN: &str = "https://192.168.1.152:8443/kayit/api/cihaz";
/// Kayıt servisinin kendi CA sertifikası (Karekod Kayit CA, EC P-256, 2036'ya kadar).
/// SHA-256: B4:66:A9:29:3F:DA:80:85:28:1D:2C:81:82:23:63:97:CF:4F:0F:F7:EC:0C:77:4A:8A:72:F2:09:BF:A0:A1:C1
const KAYIT_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIB0jCCAXigAwIBAgIUXjxyDOpOTH+LxQ47yMpb/dlYPTQwCgYIKoZIzj0EAwIw
NTEYMBYGA1UECgwPS2FyZWtvZCBCaWxpc2ltMRkwFwYDVQQDDBBLYXJla29kIEth
eWl0IENBMB4XDTI2MTIxNzExMTUwMVoXDTM2MTIxNDExMTUwMVowNTEYMBYGA1UE
CgwPS2FyZWtvZCBCaWxpc2ltMRkwFwYDVQQDDBBLYXJla29kIEtheWl0IENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIjQNSjkuI58EGF7bTRlyllIoUbsFLQf9
UVAJ7XKfZXIV04ohrPTDldw6gi+g35U7urAogZJCD9/9YlSUYWitIqNmMGQwHQYD
VR0OBBYEFCxzTr9CQKXj2VQ3xgfpgORfNMAiMB8GA1UdIwQYMBaAFCxzTr9CQKXj
2VQ3xgfpgORfNMAiMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEG
MAoGCCqGSM49BAMCA0gAMEUCIFS2gjMikIGDU6fI7d84ZSAEzFQ2RZlRuHeMqoZJ
mvCUAiEAx3BCTdtc/BtW0llvztjicM/w68wQA4sbNR1+Lxa4oB0=
-----END CERTIFICATE-----\n";
/// Zabbix Agent 2 (Windows amd64, OpenSSL) resmî MSI adresi ve SHA-256 özeti.
const AGENT_MSI_URL: &str =
    "https://cdn.zabbix.com/zabbix/binaries/stable/8.0/8.0.0/zabbix_agent2-8.0.0-windows-amd64-openssl.msi";
const AGENT_MSI_SHA256: &str = "fce3ee0c5921b124ab6d8481bae5d3b822f0cb84ee761428c9db29ec0be7a237";
/// Dış adrese ofis içinden ulaşılamadığında aynı Zabbix sunucusunun yerel adresi.
/// ServerActive'de ";" aynı sunucunun yedek adreslerini ayırır ("," ayrı sunucular demektir).
const ZABBIX_LAN: &str = "192.168.1.152:10051";

const OPTION_HOSTID: &str = "karekod-hostid";
const OPTION_SUBE: &str = "karekod-sube";
const OPTION_TOKEN: &str = "karekod-cihaz-token";
const OPTION_SIFRE_SURUM: &str = "karekod-sifre-surum";
/// Panelden verilen kalıcı şifrenin kontrol aralığı.
const AYAR_ARALIGI: std::time::Duration = std::time::Duration::from_secs(300);

pub fn is_registered() -> bool {
    // Agent MSI tanımlı olmayan derlemede ekran gösterilmez.
    AGENT_MSI_URL.is_empty() || !LocalConfig::get_option(OPTION_HOSTID).is_empty()
}

pub fn default_pc_name() -> String {
    crate::common::hostname()
}

/// Başarıda boş, hatada kullanıcıya gösterilecek Türkçe mesaj döner.
pub fn register(sube_kodu: String, sifre: String, pc_adi: String) -> String {
    match register_(sube_kodu.trim(), &sifre, pc_adi.trim()) {
        Ok(()) => String::new(),
        Err(e) => {
            log::error!("Karekod kayıt hatası: {:?}", e);
            e.to_string()
        }
    }
}

fn register_(sube_kodu: &str, sifre: &str, pc_adi: &str) -> ResultType<()> {
    let sube_kodu = sube_kodu.to_ascii_uppercase();
    let sube_kodu = sube_kodu.as_str();
    if !(4..=6).contains(&sube_kodu.len()) || !sube_kodu.chars().all(|c| c.is_ascii_alphanumeric())
    {
        bail!("Şube kodu 4-6 harf veya rakam olmalı.");
    }
    if sifre.len() != 5 || !sifre.chars().all(|c| c.is_ascii_digit()) {
        bail!("Şube şifresi 5 rakam olmalı.");
    }
    if pc_adi.is_empty() {
        bail!("Bilgisayar adı boş olamaz.");
    }
    if KAYIT_URL.is_empty() || KAYIT_CA_PEM.is_empty() {
        bail!("Kayıt servisi bu sürümde henüz tanımlı değil.");
    }
    let rustdesk_id = hbb_common::config::Config::get_id();
    let yerel_ip = local_ip();
    let body = json!({
        "sube_kodu": sube_kodu,
        "sifre": sifre,
        "pc_adi": pc_adi,
        "rustdesk_id": rustdesk_id,
        "yerel_ip": yerel_ip,
        "isletim_sistemi": hbb_common::whoami::distro(),
    });

    let (status, v) = match istek("", &body, None) {
        Ok(r) => r,
        Err(e) => {
            log::error!("Kayıt servisine bağlanılamadı: {:?}", e);
            bail!("Sunucuya bağlanılamadı. İnternet bağlantınızı kontrol edin.");
        }
    };
    if status != 200 {
        let hata = v["hata"].as_str().unwrap_or("Kayıt başarısız oldu.");
        bail!("{}", hata);
    }
    let hostid = match &v["hostid"] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let token = v["cihaz_token"].as_str().unwrap_or_default();
    let psk_identity = v["psk_identity"].as_str().unwrap_or_default();
    let psk = v["psk"].as_str().unwrap_or_default();
    let zabbix = v["zabbix_sunucu"].as_str().unwrap_or_default();
    if hostid.is_empty() || token.is_empty() || psk.is_empty() || zabbix.is_empty() {
        bail!("Sunucudan eksik yanıt geldi.");
    }
    if !psk.chars().all(|c| c.is_ascii_hexdigit()) || psk.len() < 32 {
        bail!("Sunucudan geçersiz anahtar geldi.");
    }

    let zabbix = if zabbix.contains(ZABBIX_LAN) {
        zabbix.to_owned()
    } else {
        format!("{};{}", zabbix, ZABBIX_LAN)
    };
    install_agent(&rustdesk_id, token, psk_identity, psk, &zabbix)?;
    LocalConfig::set_option(OPTION_TOKEN.to_owned(), token.to_owned());
    LocalConfig::set_option(OPTION_SIFRE_SURUM.to_owned(), String::new());
    LocalConfig::set_option(OPTION_HOSTID.to_owned(), hostid);
    LocalConfig::set_option(OPTION_SUBE.to_owned(), sube_kodu.to_owned());
    // Kalıcı şifre: başaramazsa arka plandaki eşitleme yeniden dener.
    sifre_yanitini_uygula(&v);
    Ok(())
}

fn istemci() -> ResultType<reqwest::blocking::Client> {
    let ca = reqwest::Certificate::from_pem(KAYIT_CA_PEM.as_bytes())?;
    Ok(reqwest::blocking::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(30))
        .build()?)
}

/// Kayıt servisine POST; sunucuyla aynı yerel ağdaysa önce yerel adres denenir,
/// bağlanılamazsa diğer adrese geçilir. `yol` "/ayar" gibi bir ektir.
fn istek(yol: &str, body: &Value, token: Option<&str>) -> ResultType<(u16, Value)> {
    let client = istemci()?;
    let (ilk, ikinci) = if local_ip().starts_with("192.168.1.") {
        (KAYIT_URL_LAN, KAYIT_URL)
    } else {
        (KAYIT_URL, KAYIT_URL_LAN)
    };
    let gonder = |taban: &str| {
        let mut r = client.post(format!("{}{}", taban, yol)).json(body);
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        r.send()
    };
    let resp = match gonder(ilk) {
        Ok(r) => r,
        Err(e) if e.is_connect() || e.is_timeout() => {
            log::warn!("Kayıt servisine {} üzerinden ulaşılamadı: {:?}", ilk, e);
            gonder(ikinci)?
        }
        Err(e) => return Err(e.into()),
    };
    let status = resp.status().as_u16();
    Ok((status, resp.json().unwrap_or(Value::Null)))
}

fn sayi(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Yanıttaki "rustdesk_sifre"/"sifre_surum" yeniyse kalıcı şifre olarak uygular.
/// Şifre bağlantı uyarısını kapatmaz; yalnızca tek kullanımlık şifreye ek olarak geçerli olur.
fn sifre_yanitini_uygula(v: &Value) {
    let (Some(sifre), Some(surum)) = (v["rustdesk_sifre"].as_str(), sayi(&v["sifre_surum"])) else {
        return;
    };
    let yerel = LocalConfig::get_option(OPTION_SIFRE_SURUM)
        .parse::<i64>()
        .unwrap_or(0);
    if sifre.is_empty() || surum <= yerel {
        return;
    }
    if let Err(e) = crate::ipc::set_permanent_password(sifre.to_owned()) {
        log::error!("Kalıcı şifre uygulanamadı: {:?}", e);
        return;
    }
    // Hem tek kullanımlık hem kalıcı şifre kabul edilsin.
    crate::ipc::set_option("verification-method", "use-both-passwords");
    LocalConfig::set_option(OPTION_SIFRE_SURUM.to_owned(), surum.to_string());
    log::info!("Kalıcı şifre sürüm {} uygulandı", surum);
}

fn ayar_esitle() {
    let token = LocalConfig::get_option(OPTION_TOKEN);
    if token.is_empty() || LocalConfig::get_option(OPTION_HOSTID).is_empty() {
        return;
    }
    let uygulanan = LocalConfig::get_option(OPTION_SIFRE_SURUM)
        .parse::<i64>()
        .unwrap_or(0);
    match istek(
        "/ayar",
        &json!({ "uygulanan_surum": uygulanan }),
        Some(&token),
    ) {
        Ok((200, v)) => sifre_yanitini_uygula(&v),
        Ok((401, _)) => {
            // Kayıt başka yerden yenilenmiş ya da silinmiş: kayıt ekranı yeniden açılır.
            log::warn!("Cihaz kaydı geçersiz, yeniden kayıt gerekiyor");
            for k in [OPTION_TOKEN, OPTION_HOSTID, OPTION_SIFRE_SURUM] {
                LocalConfig::set_option(k.to_owned(), String::new());
            }
        }
        Ok((s, _)) => log::warn!("Ayar eşitleme yanıtı: {}", s),
        Err(e) => log::warn!("Ayar eşitlenemedi: {:?}", e),
    }
}

/// Uygulama açılışında bir kez çağrılır: hemen, sonra 5 dakikada bir ayarları eşitler.
pub fn baslat() {
    static BASLADI: std::sync::Once = std::sync::Once::new();
    BASLADI.call_once(|| {
        std::thread::spawn(|| loop {
            ayar_esitle();
            std::thread::sleep(AYAR_ARALIGI);
        });
    });
}

fn local_ip() -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("78.187.32.82:21116")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Agent'ı tek bir yönetici onayıyla (UAC) kurar. Gizli değerler yalnızca kullanıcının
/// kendi %TEMP% klasöründeki betikte durur ve betik kendini siler.
#[cfg(windows)]
fn install_agent(
    rustdesk_id: &str,
    token: &str,
    psk_identity: &str,
    psk: &str,
    zabbix: &str,
) -> ResultType<()> {
    if AGENT_MSI_URL.is_empty() || AGENT_MSI_SHA256.is_empty() {
        bail!("İzleme bileşeni bu sürümde henüz tanımlı değil.");
    }
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dir = Join-Path $env:ProgramData 'KarekodDESTEK'
$log = Join-Path $dir 'kurulum.log'
function Yaz($m) {{ try {{ Add-Content -Path $log -Value ((Get-Date -Format 's') + ' ' + $m) }} catch {{}} }}
try {{
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Yaz 'Kurulum basladi'
  # SID ile: Turkce Windows'ta 'Administrators' grubu 'Yoneticiler' adini tasir.
  & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  Yaz ('icacls klasor: ' + $LASTEXITCODE)
  Set-Content -Path (Join-Path $dir 'cihaz.json') -Encoding UTF8 -Value (@{{ cihaz_token = {token}; rustdesk_id = {id} }} | ConvertTo-Json)
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $msi = Join-Path $dir 'zabbix_agent2.msi'
  Yaz 'MSI indiriliyor'
  Invoke-WebRequest -UseBasicParsing -Uri {url} -OutFile $msi
  $hash = (Get-FileHash $msi -Algorithm SHA256).Hash
  Yaz ('MSI indirildi, ozet ' + $hash)
  if ($hash -ne {sha}) {{ throw 'MSI ozeti uyusmuyor' }}
  $pskFile = Join-Path $dir 'karekod.psk'
  Set-Content -Path $pskFile -Value {psk} -NoNewline -Encoding ASCII
  $msiLog = Join-Path $dir 'msiexec.log'
  # Bosluk iceren degerler tirnak icinde verilmeli; Start-Process diziyi tirnaksiz birlestirir.
  $msiArgs = '/i "' + $msi + '" /qn /norestart /l*v "' + $msiLog + '"' +
    ' SERVER=127.0.0.1 SERVERACTIVE="' + {zabbix} + '" HOSTNAME="PC-' + {id} + '"' +
    ' ENABLEPATH=0 TLSCONNECT=psk TLSACCEPT=psk' +
    ' TLSPSKIDENTITY="' + {pskid} + '" TLSPSKFILE="' + $pskFile + '"'
  Yaz 'msiexec basliyor'
  $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
  Yaz ('msiexec cikis kodu: ' + $p.ExitCode)
  if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {{ throw ('msiexec ' + $p.ExitCode + ' (ayrinti: ' + $msiLog + ')') }}
  $conf = Join-Path $env:ProgramFiles 'Zabbix Agent 2\zabbix_agent2.conf'
  if ((Test-Path $conf) -and -not (Select-String -Path $conf -Pattern '^DenyKey=system.run' -Quiet)) {{
    Add-Content -Path $conf -Value "`r`nDenyKey=system.run[*]"
  }}
  $svc = Get-Service | Where-Object {{ $_.Name -like 'Zabbix Agent 2*' -or $_.DisplayName -like 'Zabbix Agent 2*' }} | Select-Object -First 1
  if ($svc) {{ Restart-Service -Name $svc.Name; Yaz ('Servis yeniden baslatildi: ' + $svc.Name) }} else {{ throw 'Zabbix Agent 2 servisi bulunamadi' }}
  Remove-Item $msi -Force -ErrorAction SilentlyContinue
  Yaz 'Kurulum tamam'
  exit 0
}} catch {{
  Yaz ('HATA: ' + $_.ToString())
  exit 1
}} finally {{
  Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
}}
"#,
        token = ps_quote(token),
        id = ps_quote(rustdesk_id),
        url = ps_quote(AGENT_MSI_URL),
        sha = ps_quote(&AGENT_MSI_SHA256.to_uppercase()),
        psk = ps_quote(psk),
        zabbix = ps_quote(zabbix),
        pskid = ps_quote(psk_identity),
    );
    let mut name = Sha256::new();
    name.update(rustdesk_id.as_bytes());
    name.update(std::process::id().to_le_bytes());
    let path = std::env::temp_dir().join(format!(
        "karekod-{}.ps1",
        hex::encode(&name.finalize()[..6])
    ));
    // Windows PowerShell 5.1 BOM'suz betiği ANSI okur; UTF-8 BOM ile yazılır.
    let mut veri = vec![0xEF, 0xBB, 0xBF];
    veri.extend_from_slice(script.as_bytes());
    std::fs::write(&path, veri)?;
    let launcher = format!(
        "$p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',{}; exit $p.ExitCode",
        ps_quote(&path.to_string_lossy())
    );
    let status = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            launcher.as_str(),
        ])
        .status();
    let _ = std::fs::remove_file(&path);
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(_) => bail!(
            "İzleme bileşeni kurulamadı. Ayrıntı: C:\\ProgramData\\KarekodDESTEK\\kurulum.log"
        ),
        Err(e) => bail!("İzleme bileşeni başlatılamadı: {}", e),
    }
}

#[cfg(not(windows))]
fn install_agent(_: &str, _: &str, _: &str, _: &str, _: &str) -> ResultType<()> {
    bail!("İzleme bileşeni yalnızca Windows'ta kurulabilir.");
}
