# xpars

GET tabanlı reflected ve DOM XSS tarayıcı. xss0r'un gözlemlenen davranışından
(Anka ile analiz) türetilmiş clean-room, özgün bir Python uygulamasıdır. Orijinalin
kodu, payload veritabanı veya markası kopyalanmaz.

Yalnızca sahip olduğun ya da yazılı yetkin olan hedeflerde kullanılır.

## Kurulum

```
pip install -e .
```

## Kullanım

```
python -m xpars --get -u "http://host/path?p=1"
python -m xpars --get --urls hedefler.txt --payloads payloads.txt -o rapor.json
python -m xpars -u example.com --crawl
python -m xpars -u example.com --crawl 2 --max-pages 100
```

İki giriş biçimi var: parametreli URL (ya da `--urls` listesi) doğrudan test edilir;
ya da bir domain verip `--auto` ile xpars pasif toplama (Wayback) + crawl (link, GET/POST
form, inline JS, harici .js, robots/sitemap) + temizlik + tarama yapar.

Ek bayraklar: `--proxy http://127.0.0.1:8080` (Burp'e yönlendir), `--data "q=1&r=2"`
(POST gövdesi test et), `--json` (`--data` alanlarını JSON gövdesi olarak gönder),
`--header-scan` (Referer/User-Agent/X-Forwarded-For/Origin/cookie yansımasını test et),
`--path-scan` (URL yol segmentlerine enjekte et: /urun/BURAYA),
`--stored` (kalıcı/second-order XSS: enjekte et, sonra taranan sayfalarda ara),
`--rps N` (host başına saniyede en çok N istek; nazik tarama),
`--max-rps N` (bütün hostlara toplamda saniyede en çok N istek; aynı CDN ya da WAF arkasındaki çok hostlu hedefte), engel görülen hostta uyarlamalı yavaşlama varsayılan açık: üst üste 3 engel (403, 406, 429, 503, engel sayfası ya da bağlantı hatası) o hostun istek aralığını iki katına çıkarır (taban en az 0,5 sn), en çok 8 kat; 2 dakika engel görülmezse bir kademe geri hızlanır; olaylar `yavaslama` / `hizlanma` (kapatmak: `--no-adapt`). Tarayıcı aşamasının alt kaynak istekleri bu sınırlara tabi değildir.
`--no-post` (POST ve JSON formlarını tarama; iletişim/destek formu kayıt ya da e-posta üretmesin diye),
Ağ hatası alan GET işi `--state` dosyasına bitti diye yazılmaz, `--resume` ile yeniden denenir.
`--multipart` (POST formlarını multipart/form-data gönder; WAF/parsing atlatma),
`--json-data '{...}'` (iç içe JSON gövde şablonu; tüm string yaprakları tek tek test edilir),
`--blind-url URL` + `--blind-listen HOST:PORT` + `--blind-wait SN` (kör XSS OOB),
`--graphql-query 'Q'` + `--graphql-vars '{...}'` + `--graphql-url URL` (GraphQL
gövdesi: `variables` alanları ve gerekirse `query` enjekte edilir),
`--csti` (istemci-taraflı template enjeksiyonu: Angular/Vue `{{expr}}` degerlendirmesi),
`--evade` (WAF/filtre varken payload'ları encoding varyasyonlarıyla cogalt),
`--fail-on-finding` (bulgu varsa cikis kodu 3; CI icin), `--subdomains`,
`--endpoints uclar.txt` (tam uç listesini kaydet), `--aggressive-dedup`, `--no-dedup`.
GET formu, POST formu ve JSON gövdeli uçlar otomatik test edilir.

Tespit çekirdeği:
- Bir parametre birden çok yerde (ör. hem `<title>` hem gövde) yansıyabilir; xpars tüm
  yansımaları toplar ve en sömürülebilir bağlamı seçer, hiçbirini kaçırmaz. Bağlamlar:
  html, attribute (tırnaklı/tırnaksız), script, rcdata, style, comment, **uri** (href/src
  gibi URI attribute, `javascript:`), json, encoded.
- **Karakter hayatta kalma haritası**: her probe'ta `< > ' " ` + "`" + ` ( ) ; / { } = \` karakterlerinin
  hangisinin ham geçtiği, hangisinin entity'ye çevrildiği ölçülür (`ham-kar` alanı). Payload
  seçimini ve bypass kararını bu bilgi yönlendirir.
- **İskelet eşleşmesi**: payload birebir yansımasa da (boşluk esnetme, kısmi dönüşüm) tag +
  event-handler imzası ham olarak bir arada görünüyorsa "çalıştı" sayılır; escape edilmiş
  `&lt;` ve sayfanın kendi tag'leri yanlış pozitif üretmez.

Giriş noktaları (hiçbir yüzey kaçmasın):
- URL query parametreleri, **yol segmentleri** (`--path-scan`), GET/POST formları,
  **düz ve iç içe JSON gövde alanları** (`--json`, `--json-data`), **multipart form alanları**
  (`--multipart`), **GraphQL `variables`/`query` alanları** (`--graphql-query`),
  **HTTP header** ve **cookie** değerleri (`--header-scan`).
- **İstemci-taraflı template enjeksiyonu** (`--csti`): query parametresine benzersiz bir
  aritmetik ifade (`{{1337*1337}}`, `${1331*1333}`) enjekte eder; sonuç (1787569) ham
  ifade yerine yansıyorsa template motoru girdiyi degerlendirmiş demektir (Angular/Vue
  gibi) ve CSTI raporlanır. Yalnizca degerlendirme olunca tetikler, duz yansima FP uretmez.
- **Kalıcı yüzey** (`--stored`): bir forma ya da parametreye enjekte edilen işaretli payload,
  taranan diğer sayfalarda ham olarak geri geliyorsa stored/second-order XSS raporlanır.
- **Kör (blind) XSS** (`--blind-url`/`--blind-listen`): tüm yüzeylere işaretli bir beacon
  (`<script src=callback/MARKER>`) enjekte eder; yerleşik HTTP toplayıcı geri-aramayı yakalayınca
  MARKER sayesinde hangi noktanın tetiklendiğini raporlar. Admin panelleri gibi gecikmeli
  tetiklenen noktalar için `--blind-wait` ile toplayıcı açık tutulur.

Üst düzey yetenekler:
- Tarayıcı doğrulaması (Playwright/Chromium kuruluysa **varsayılan açık**, TTY olmasa da;
  `--no-confirm` kapatır, `--confirm` zorlar). Her denemede benzersiz bir işaret kullanılır;
  yalnız o işaretle açılan dialog sayılır (sayfanın kendi `alert`'i bulgu üretmez).
  - Kendiliğinden tetiklenen yük `critical`; yalnız görünür bir elemanda hover/click/focus
    ile tetiklenen yük `high` + `trigger=interaction`. Gizli elemanlara sentetik olay
    gönderilmez.
  - HEADER/COOKIE bulguları tetiklense de `medium` + not: kurbanın tarayıcısı o değeri
    göndermez, zincir olmadan çoğu programda geçersizdir.
  - POST-JSON/GraphQL: yanıt `text/html` değilse sayfaya yazılmaz, doğrulanmaz; doğrulanırsa
    `high` (sitesiz saldırı için sunucunun text/plain gövdeyi kabul etmesi gerekir).
    GET yanıtı HTML/XML/SVG değilse (ör. `application/json`) tarayıcıya hiç gönderilmez.
  - `alert` kelimesi engellenip yanıtlar 403/406/429/503 dönerse aynı yükler `confirm`/`prompt`
    ile yeniden denenir. Kısaltılan yansımalar için `alert(xqm)` biçimli kısa yükler denenir
    (işaret `window.xqm` ile sayfaya önceden konur); PoC'ye `alert(1)` biçimi yazılır.
  - Tarayıcı aşaması `--user-agent`, `-H`, `--cookie` ve `--rps` ayarlarına uyar (hız
    sınırı sayfa ve çerçeve açılışlarına uygulanır; sayfanın kendi alt istekleri bekletilmez,
    yoksa sürekli istek atan sayfada kuyruk bitmez); görsel, medya ve font istekleri kesilir.
    Script ve stil dosyalarını tarayıcının kendisi indirir; gelen yanıt bellekte tutulur ve
    sonraki sayfalarda bellekten verilir (tarayıcı başına 64 MB; `no-store`, `Vary: Cookie`,
    yönlendirme yanıtları ve 4 MB üstü yanıt önbelleğe girmez; `Set-Cookie` yeniden
    uygulanmaz).
    Bellekten verilen yanıt koşu kaydında istek sayılmaz.
    Etkileşim adımı silme, çıkış, ödeme, gönderme gibi yazılı düğmelere tıklamaz.
  - Bekçi: bir sayfa işi `--stall-limit` sn (vars. 60 ya da 6 x `--confirm-timeout`)
    ilerlemezse tarayıcı öldürülür. `--state` verilmişse süreç 75 koduyla çıkar; aynı komut
    `--resume` ile yeniden koşunca takılan iş (o sayfanın statik DOM adayları dahil) önce
    atlanır, en sonda bir kez yeniden denenir; ikinci kez takılan iş kalıcı olarak atlanır.
    Biten doğrulamalar (bulgu, DOM izleme, statik DOM) yeniden yapılmaz, keşif (`--crawl`,
    `--render`) `<state>.kesif.json` önbelleğinden gelir, statik DOM geçişi tekrarlanmaz.
    Render her sayfayı `<state>.render.jsonl` günlüğüne, render öncesi crawl sonucunu
    `<state>.kesif-crawl.json` dosyasına yazar; devamda crawl yeniden yapılmaz, biten sayfalar
    yeniden açılmaz, takılan sayfa ilk iş olarak bir kez daha açılır. `--resume` verilmezse
    bu iki dosya silinir. `--state` yoksa doğrulamada takılan iş yeni tarayıcıyla sonda bir
    kez denenir, render ise o ana kadar bulduklarıyla biter; tarayıcı 30 sn içinde
    toparlanmazsa süreç 75 ile çıkar. Takılma anının yığın dökümü koşu klasöründe `takilma-yigini.txt`.
    Sarmalayıcıda 75 kodunu `--resume` ile yeniden başlatmak yeterlidir.
    Playwright sürücüsü koparsa (örneğin bellek tükenince) o anki sayfa bitti sayılmaz;
    `--state` ile süreç 75 ile çıkar (render dahil), devamda sayfa takılan iş gibi bir kez
    daha denenir. `--state` yoksa doğrulama durur, o ana kadarki sonuçlar raporlanır ve özet
    `aborted` alanında yazılır. Tarayıcı ya da sekme çökerse sayfa bitti sayılmaz, tarayıcı
    yeniden açılır ve sayfa sonda bir kez daha denenir; render çöken sayfayı kuyruğa geri
    koyar. Tarayıcı açılışı `240` sn içinde bitmezse ya da hata verirse `--state` ile süreç
    75 ile çıkar; tarayıcı kurulu değilse (`playwright install` gerekir) çıkış kodu 4'tür.
    Doğrulama başka bir sebeple yarıda durursa (`aborted`) `--state` ile çıkış kodu 75'tir.
  - Bellek: tarayıcı `--browser-recycle` sayfada bir (vars. 100) kapatılıp yeniden açılır,
    script ve stil önbelleği yenilemede korunur. Sistem belleği `--mem-limit` yüzdesini
    (vars. 90; Windows'ta commit, Linux'ta RAM ile takas) geçince yeni sayfa açılmaz,
    yüzde 85'in altına inene kadar beklenir; bekleme koşu kaydına `bellek-dolu` olarak
    düşer. Render da doğrulama gibi resim, video ve font isteklerini indirmez.
    DOM izleme yalnız HTML yanıtlı sayfalara yapılır.
  - **Çalışma anı DOM izleme**: her sayfa, kaynaklara (query adları, `#/` rota parametreleri,
    hash ve hash içi `ad=değer` çiftleri, `window.name`, `postMessage`) ayrı kanarya konarak
    açılır. `postMessage` yabancı origin, hedef host adını içeren sahte origin'ler ve sayfa
    betiklerinde `origin.indexOf/includes/startsWith(...)` ile karşılaştırılan adlardan
    türetilen origin'lerle gönderilir. Betiklerde `location.pathname` ya da
    `document.referrer` geçen sayfalar ikinci bir geçişte yol sonuna ve saldırgan sayfa
    referrer'ına kanarya konarak izlenir. Gözlemden sonra sayfadaki görünür elemanlara
    tıklanır (tıklamayla tetiklenen sink'ler `trigger=interaction`). Gözlem geçişinde
    `eval` de sarılır. Sayfa kanaryalı URL'ye 4xx dönerse yalnız var olan ve toplanan
    adlarla yeniden açılır. Aynı sayfada birden fazla HTML sink'i varsa bir kaçış sondası
    (`<x'"`) ile değeri kaçışlanan akışlar elenir, ham akışlar önce denenir.
    innerHTML/outerHTML/insertAdjacentHTML/document.write/srcdoc/createContextualFragment/
    DOMParser/setTimeout-string/Function/setAttribute(on*, href, src)/script.src ve yönlendirme
    kancalanır. Kanarya bir sink'e ulaşırsa sink türüne uygun yükle (markup, JS kırılımı,
    `javascript:`) yeniden açılır ve dialog beklenir. Sayfanın `URLSearchParams.get` ile
    okuduğu adlar da çalışma anında toplanıp ikinci geçişte denenir. Başka hosttan (CDN)
    yüklenen betikler de kapsanır.
  - Angular/Vue izi görülen sayfada istemci-taraflı template sondası (`{{7*191}}`) metinde
    değerlendirilirse çalıştırma yüküyle doğrulanır.
  - Statik DOM ipuçlarından yalnız çalışma anında karşılanamayanlar (cookie, storage, eval)
    kaba kuvvetle denenir (`--dom-brute-cap`, varsayılan 30).
  - `--confirm-wait` (ms, varsayılan 2000): sayfa başına temel bekleme. Sayfa açılışta
    6 sn'ye kadar bir `setTimeout` kurduysa bekleme o zamanlayıcı bitene kadar uzar
    (en fazla 4,5 sn ek). `--taint-pages` (host başına, varsayılan 40); sınır yüzünden
    izlenmeyen sayfa sayısı çıktıda yazılır.
- `--html rapor.html`: tek dosya, dış kaynak yüklemeyen HTML rapor (severity rozetleri,
  doğrulanmış DOM XSS sayısı, WAF/CSP özeti, doğrulandı ve PoC sütunlu DOM tablosu, her
  bulgu için kopyala-çalıştır `curl` PoC).
- CSP farkındalığı: yanıtın `Content-Security-Policy` başlığı okunur; inline script'i
  engelleyen bir politika varsa bulguya not düşülür (execution için `--verify` ile teyit).
- Her bulgu hazır bir `curl` PoC ile raporlanır (GET/POST/JSON/header/cookie'ye göre).
- `--insecure`: TLS doğrulamasını atla (kendinden imzalı sertifikalı laboratuvarlar).
- Çıktı JSON (`-o`), metin (severity sıralı) ve HTML birlikte üretilebilir.
- `--log dosya`: gönderilen her istek anında (flush'lı) log dosyasına yazılır; tarama
  yarıda kesilse bile kanıt kalır. `-v/--verbose` aynısını stderr'e basar.
- `--detect [dosya]`: bir bulgu çıktığı an tek satır olarak detect dosyasına eklenir
  (varsayılan `detect.txt`, append + tekilleştirme). JSON/HTML rapor bitmeyi beklerken
  bulgular canlı birikir; uzun taramada ve süreç ölse de bulgu listesi elde kalır.
  Tarayıcıda doğrulananlar `-confirmed` ekli dosyaya, doğrulandıkları anda taşınır; önceki
  koşuların satırları korunur.
- Dayanıklılık: yanıt gövdesi 8 MB'a kadar okunur (OOM koruması), 429'da Retry-After
  ile üstel bekleme, hata yalıtımı, bulgu tekilleştirme, her bulguda severity/how alanı.

Genişletilmiş yetenekler:
- `--full-payloads`: xss0r davranış analizinden türetilmiş genişletilmiş payload
  havuzu (`xpars/data/payloads_full.txt`, ~4500 vektör, marka izleri temizlenmiş).
  Kapsamlı ama yavaş; hedef başına çok istek atar. İnce tarama için `--payloads`
  ile kendi listeni ver.
- `--crlf`: CRLF/header-injection -> XSS denemesi (header split, Set-Cookie, gövde ayırma).
- `--brute-params`: parametresiz uçlara yaygın parametre adlarını (q, id, url, redirect...)
  körlemesine ekler. Hızlı ama kaba; gerçek keşif için aşağıdaki `--discover`.
- `--discover`: Arjun tarzı anomali tabanlı gizli parametre keşfi. Önce hedefe birkaç
  rastgele istekle kararlı bir yanıt parmak izi (durum kodu, başlık kümesi, uzunluk,
  satır/kelime sayısı, yönlendirme) çıkarır ve her istekte kendiliğinden değişen
  faktörleri atar (yanlış pozitif koruması). Sayfa girdisini aynen yansıtıyorsa
  yansıma sinyali ve boyut faktörleri devre dışı bırakılır. Sonra sözlüğü öbeklere
  bölüp her öbeği tek istekte dener, anomali veren öbeği ikili arama ile tekil
  parametreye kadar daraltır; her aday ikinci bir istekle doğrulanır. Böylece binlerce
  ad az sayıda istekle taranır. Bulunan gizli parametreler doğrudan XSS motoruna
  (bağlam tespiti -> payload -> tarayıcı doğrulama) beslenir.
  - `--discover-full`: gömülü geniş sözlük (`xpars/data/params.txt`, ~360 ad).
  - `--param-wordlist dosya.txt`: kendi parametre sözlüğün (SecLists gibi).
  - `--discover-chunk N`: başlangıç öbek boyu (GET'te URL uzunluğuna göre otomatik kısılır).
  - `--discover-method GET|POST`: keşif isteğinin yöntemi (POST gövdede dener).
  - `--discover-endpoints N`: host başına kaç ayrı uçta keşif yapılacağı (yol başına
    tekilleştirilir). Sayfanın HTML ve JS'inden çıkarılan parametre adları sözlüğün başına
    eklenir.
- `--passive`: pasif URL toplama (Wayback/urlscan/OTX). Ayrı bir bayraktır; `--auto`
  artık yalnızca crawl yapar, pasif için `--passive` eklenir.
  - `--passive-sources wayback,urlscan,otx,crtsh,hackertarget`: kaynak seçimi.
    Varsayılan wayback + urlscan + otx; `--subdomains` ile crt.sh ve hackertarget
    eklenir (hepsi anahtarsız).
- WAF/CDN parmak izi her host icin otomatik calisir (Cloudflare, Akamai, Imperva, Sucuri,
  PerimeterX, F5, Barracuda, CloudFront, DataDome...). `--no-waf` ile kapatilir.
- Taban istekte engellenen GET parametresi ikiye ayrılır: özgün URL de engelli ve sayfada
  engel metni yoksa `kapali-sayfa` (herkese kapalı sayfa ya da host çapında metinsiz IP
  engeli); engel metni, 429 ya da yalnız işaretli istekte engel varsa `waf-taban-engeli`
  (sitenin kendi 403 sayfası da buraya düşebilir). İkisi de tarama sonunda, o hosttaki son
  engelden (taban ya da yük isteği) `--waf-retry-wait` sn (vars. 300, negatif = kapalı)
  sonra bir kez yeniden denenir: önce özgün URL'ye tek istek gider, hâlâ engelliyse
  parametreler denenmeden "hâlâ engelli" sayılır, açıldıysa parametreler baştan taranır.
  `--state` ile bekleyen liste ve son engel zamanı devamda korunur. POST, JSON, başlık ve
  yol enjeksiyonu yeniden denenmez; yük aşamasında WAF kesicisine takılan parametre de
  yeniden denenmez (aynı yükler engeli yeniden tetikler).
- `--stop-on-confirm`: bir host doğrulanınca o host için kalan hedefleri atla (varsayılan
  KAPALI; tam kapsam korunur).
- `--param-budget N`: parametre başına en fazla payload isteği (varsayılan 600, `--recall`
  ile 3000; 0 = sınırsız). Bütçe dolarsa bulguya `budget_exhausted` düşer ve kapsam
  satırında uyarı basılır. Aynı yük farklı bağlamlar için ikinci kez gönderilmez; ham
  kalmayan karaktere dayanan yük hiç gönderilmez.
- `--state dosya.jsonl` + `--resume`: biten her iş, bulgu, tarayıcı doğrulama sonucu ve
  izlenen sayfa anında diske yazılır; yarıda kalan tarama `--resume` ile kaldığı yerden
  sürer, tarayıcı işi de tekrarlanmaz. Ctrl+C doğrulama aşamasında da o ana kadarki
  sonuçları yazar ve devam komutunu gösterir.
- `--render-pages N`: JS-render sınırı host başınadır.
- `--stored-max N`: stored modda en fazla enjeksiyon (varsayılan 40); önce formlar, sonra
  GET parametreleri denenir. Form gönderimi hedefte kayıt ya da e-posta oluşturabilir.
- Varsayılan User-Agent bir masaüstü Chrome dizesidir; programın istediği tanıtıcı için
  `--user-agent` ya da `-H` kullanılır.

### Koşu kaydı

Her tarama `~/.xpars/runs/<tarih-saat>_<host>/` altına kendi kaydını bırakır (kök
`--run-dir` ya da `XPARS_RUNS` ile değişir, `--no-runlog` kapatır). Son koşunun yolu
`~/.xpars/runs/SON.txt` dosyasındadır. Dosyalar satır satır yazılır; süreç öldürülse de
o ana kadarki kayıt kalır.

- `ozet.md`: komut, commit ve kod özeti, süre, bitiş durumu, istek ve durum kodu sayıları,
  parametre kararlarının dağılımı ve **yakın kaçaklar**: yansıyıp ham `<`/tırnak taşıdığı
  halde bulgu çıkmayan parametreler, bütçesi biten parametreler, WAF engelleri, tespit
  edilip tarayıcıda doğrulanmayanlar, görülüp doğrulanamayan DOM akışları.
- `olaylar.jsonl`: her parametre için karar ve nedeni (`bulgu`, `yansima-yok`,
  `yansidi-kirilma-yok`, `prob-yansimadi`, `waf-taban-engeli`, `kapali-sayfa`, `yanit-yok`;
  yeniden denemede `tekrar`), bağlam,
  ham kalan karakterler, gönderilen yük sayısı, yanıttan kesit; her tarayıcı doğrulaması;
  her DOM izleme sayfasının kaynak, sink, kaçış ve sonuç izi; hatalar.
- `istekler.jsonl`: her HTTP isteği (yöntem, URL, durum, süre, bayt); `B-` önekli
  satırlar tarayıcının aldığı yanıtlardır.
- `konsol.txt`, `sonuc.json`, `hatalar.log` (istisna ve iz), `calisma.json` (sürüm,
  pid, durum: `tamamlandi`, `kesildi`, `coktu`; `calisiyor` kalmışsa süreç sert
  öldürülmüştür).
- Cookie, `Authorization` ve token/şifre adlı parametre değerleri `***` ile maskelenir.
  Büyük taramada `istekler.jsonl` onlarca MB olabilir.

Bayraklar xss0r ile hizalı: `--get`, `--urls`, `--payloads`, `--shuffle`, `--clear`,
`-t/--threads`, `--delay`, `--timeout`, `--blind`, `-H/--header`, `--cookie`,
`--user-agent`, `--scope`, `--exclude`, `-o/--output`.

## Güvenlik

- `--scope` allowlist, `--exclude` denylist. `europa.eu` ve `unesco.org` varsayılan
  olarak reddedilir.

## Ne yapar

- Gizli/görünmeyen parametreleri anomali tabanlı keşifle bulur (`--discover`) ve
  bulunan parametreleri doğrudan XSS testine taşır; böylece sadece görünen değil
  görünmeyen saldırı yüzeyi de taranır.
- URL query, yol segmenti, form, düz ve iç içe JSON gövde, multipart, GraphQL
  (`variables`/`query`), header ve cookie noktalarına benzersiz işaretçili prob enjekte
  eder, tüm yansımaları bulup bağlamı (html, attribute, event_handler, script, rcdata, style,
  comment, uri, json, encoded) sınıflandırır. Prob bir bitiş işaretiyle kapanır; yansıyan
  parça hizalanarak her karakterin ham mı, entity mi, kaçışlı mı geldiği ayrı ayrı
  belirlenir (uygulamanın kendi `">` karakterleri bizimkiyle karışmaz). Birleşik prob
  yansımazsa (örneğin `<` görünce sayfa değişiyorsa) karakter grupları ayrı problarla denenir.
- `onclick="f('GIRDI')"` gibi olay özniteliklerinde entity ile kodlanmış tırnak (`&#39;`)
  tarayıcıda çözülüp JS dizgisini kırdığı için `event_handler` bağlamı ayrıca denenir.
- Gizli `<input type=hidden>` içinde tırnak kırılabiliyorsa etkileşimsiz tetiklenen
  `content-visibility` yükü denenir.
- `<iframe srcdoc="...">` içindeki yansıma entity ile kodlansa da tarayıcı çözüp HTML olarak
  işlediği için `srcdoc` bağlamı olarak denenir. `<script src="...">` özniteliği `uri`
  sayılır ve `data:text/javascript,` yükü denenir (`javascript:` orada çalışmaz).
- Script içinde `//` ya da `/* */` yorumuna düşen yansıma yalnız satır sonu (`\n`, `\r`,
  U+2028) ya da `*/` ham geçerse çalışır sayılır; yorum içi tırnak kırılımı bulgu üretmez.
- Sayfanın kendisi 403 dönüp girdiyi ham yansıtıyorsa (hata sayfası) bu WAF bloğu sayılmaz,
  bağlam ve payload denemesi sürer.
- İstemci-taraflı template enjeksiyonunu (`--csti`) aritmetik-degerlendirme sondasıyla
  tespit eder; duz yansimayi CSTI sanmaz (yanlis pozitif uretmez).
- Kalıcı yüzeylere (`--stored`) enjeksiyon sonrası taranan sayfa korpusunda ham landing
  arar; bulursa stored/second-order XSS olarak işaretler.
- Kör XSS için (`--blind-url`/`--blind-listen`) her yüzeye işaretli beacon enjekte eder ve
  yerleşik toplayıcıyla hangi noktadan geri-arama geldiğini eşler.
- Hem satır içi script'lerde hem **harici .js dosyalarında** DOM kaynak/sink eşleşmesini
  (location.hash/search/referrer, **window.name**, **postMessage/onmessage** -> innerHTML/
  eval/document.write/jQuery gibi) tespit eder. DOM taraması host+path ve script-URL başına
  tekilleştirilir (nazik); hash tabanlı sink'ler için hazır payload ve PoC URL'si üretir.
- `--auto`/`--crawl` modunda DOM taraması, `--header-scan` ve `--path-scan` artık yalnızca
  parametreli hedefleri değil **keşfedilen tüm uçları** kapsar. Böylece parametresiz DOM-XSS
  sayfaları ve header/path yüzeyleri (ör. parametresiz bir panel) kaçmaz. Daha fazla istek
  atar; `--rps` ve `--max-pages` ile sınırlanabilir.
- JSON yanıt gövdesindeki yansımalar (`application/json`) `medium` olarak işaretlenir (saf
  JSON API genelde çalıştırılamaz); `<script type="application/json">` gibi veri blokları
  çalıştırılabilir script sanılmaz, yalnızca gerçek `</script>` breakout'u varsa bulgu üretir.
- Çok iş parçacıklı; gecikme, 429 ve 5xx yönetimli; metin, JSON ve HTML çıktılı.
