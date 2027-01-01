# GoTunnel

[English (README.md)](README.md)

**GoTunnel** یک تانل معکوس TCP تک‌فایل با پشتیبانی از ECH است که به زبان Go نوشته شده است. در این معماری، گره **Exit** (پشت NAT یا فایروال) از طریق TLS 1.3 همراه با Encrypted Client Hello (ECH) ایستا و شبیه‌سازی اثر انگشت مرورگر (uTLS) به گره عمومی **Edge** متصل می‌شود. این ساختار امکان فورواردینگ پرسرعت تک‌پورت و بازه پورت را با دو لایه استتار ضدپروب (Decoy) فراهم می‌کند.

## نصب سریع (لینوکس)

نصب آخرین نسخه منتشرشده (`linux/amd64` یا `linux/arm64`) در مسیر `/usr/local/bin/gotunnel`:

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | bash
```

نصب به همراه اعمال خودکار بهینه‌سازی TCP کرنل لینوکس (BBR + FQ و بافرهای ۱۶ مگابایتی):

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | bash -s -- --tune
```

نصب یک نسخه مشخص یا نصب در مسیر دلخواه (بدون نیاز به `sudo`):

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | VERSION=v0.1.0 INSTALL_DIR=$HOME/.local/bin bash
```

### نصب آفلاین (از فایل فشرده محلی)

اگر سرور مقصد دسترسی مستقیم به GitHub Releases ندارد، فایل نسخه منتشرشده (`gotunnel_<version>_linux_<arch>.tar.gz` و در صورت تمایل فایل `checksums.txt` در همان پوشه) را به سرور منتقل و به‌صورت آفلاین نصب کنید:

```bash
bash install.sh --file /path/to/gotunnel_v0.1.0_linux_amd64.tar.gz
```

همچنین می‌توانید مسیر فایل را با متغیر محیطی `LOCAL_FILE` تعیین کنید:

```bash
LOCAL_FILE=/path/to/gotunnel_v0.1.0_linux_amd64.tar.gz INSTALL_DIR=$HOME/.local/bin bash install.sh
```

در صورتی که فایل `checksums.txt` در کنار فایل فشرده وجود داشته باشد، اسکریپت `install.sh` پیش از نصب، اصالت SHA-256 آن را به‌طور خودکار بررسی می‌کند؛ در غیر این صورت، فایل را مستقیماً استخراج و نصب می‌کند.

## معماری و ویژگی‌های کلیدی

- **تک‌فایل اجرایی (`gotunnel`)**: شامل حالت‌های `edge`، `exit` و `run` (تشخیص خودکار حالت) به همراه دستورهای `init`، `token`، `status` و `version`.
- **ECH ایستا (خارج از باند) و uTLS**: بدون نیاز به DNS برای ECH؛ پشتیبانی از موتور `utls` (با اثر انگشت‌های `chrome`، `firefox`، `safari` یا پروفایل `randomized` ثابت در طول اجرای فرایند) و کتابخانه استاندارد `stdlib` در TLS 1.3.
- **احراز هویت متقابل یک‌دوره‌ای (1-RTT EKM-HMAC)**: پیوند مستقیم احراز هویت به دست‌تکانی TLS 1.3 از طریق `ExportKeyingMaterial` (استاندارد RFC 5705) و محافظت در برابر حمله بازپخش با کش ۶۴بخشی محدود.
- **مسیریابی استتاری دو مرحله‌ای (Two-Stage Decoy)**:
  - **مرحله اول (لایه ۴ / TCP)**: درخواست‌های غیر-TLS یا فاقد ECH مستقیماً در لایه TCP به سرور هدف واقعی (`decoy.tls_addr`) هدایت می‌شوند.
  - **مرحله دوم (پشتیبان بی‌صدای HTTP)**: اتصال‌هایی که ECH نامعتبر، SNI داخلی اشتباه یا HMAC نامعتبر دارند بدون نشت خطا و به‌صورت بی‌صدا به `decoy.http_upstream` بازپخش می‌شوند.
- **استخر چنداتصالی و مالتی‌پلکسر پرسرعت**: استفاده از `smux` نسخه ۲ (بافر دریافت ۸ مگابایت، بافر هر استریم ۱ مگابایت، حداکثر اندازه فریم ۳۲ کیلوبایت) روی استخر اتصال‌های پایدار با شماره‌گیری پلکانی، بافرهای ۳۲ کیلوبایتی `sync.Pool`، پشتیبانی کامل از نیمه‌بسته شدن TCP (`CloseWrite`) همراه با مهلت بیکاری، و سرآیند دودویی ۶ بایتی.
- **پشتیبانی بومی از بازه پورت و PROXY Protocol v2**: فوروارد تک‌پورت، بازه یک‌به‌یک، بازه با نگاشت متفاوت (shifted)، تجمیع چندپورت به یک پورت (fan-in)، استثنا کردن پورت‌ها (`exclude_ports`)، بازنویسی مقصد در سمت Exit (`target_overrides`) و سرآیند PROXY Protocol v2.
- **تاب‌آوری خودترمیم‌شونده و ضد-DPI**: تشخیص زنده بودن دو مرحله‌ای (`Suspect`/`Dead`)، ضربان کنترل با بازه تصادفی و padding متغیر، چرخش آرام و خودکار اتصال‌های استخر، صف رویدادمحور `GraceQueue` در سمت Edge، بازاتصال نمایی با جیتر کامل و ریست ۵ثانیه‌ای در سمت Exit، سقف‌های محافظتی در برابر سوءاستفاده (`limits`)، تخلیه ایمن (`Drain`) هنگام دریافت `SIGTERM`/`SIGINT` و پایش لحظه‌ای از طریق سوکت محلی (`gotunnel status`).
- **حالت‌های جایگزین برای شبکه محدود**: مسیر پیش‌فرض همچنان ریورس TLS+ECH است. اگر TCP مسدود شد می‌توان `link.transport: icmp` را فعال کرد (رمزنگاری ChaCha20-Poly1305، استریم قابل‌اطمینان، سپس همان TLS داخلی). با `link.transport: https` همان نشست داخلی داخل HTTPS معمولی حمل می‌شود تا Exit هم مستقیم و هم از پشت CDN وصل شود. با `link.topology: direct` گره Edge به Exit گوش‌دهنده وصل می‌شود. دستور `gotunnel probe --host <server>` یا `gotunnel probe --url https://cdn.example.com` بررسی یک‌طرفه است و `gotunnel probe edge|exit --peer <other>` تست دو طرفه سبک و سنگین TCP و TLS و HTTPS و ICMP را انجام می‌دهد. حمل‌ونقل UDP عمداً اضافه نشده است.

## حالت‌های شبکه محدود

استقرار پیش‌فرض روی **ریورس + TLS** می‌ماند: Exit از طریق TCP به Edge وصل می‌شود و ECH و uTLS فعال است. این حالت را اول نگه دارید.

اگر مسیر فیلتر شد، روی هر سرور جداگانه تست کنید و فقط یک تنظیم را عوض کنید:

```bash
# بررسی یک‌طرفه (سمت مقابل لازم نیست پروب را اجرا کرده باشد)
gotunnel probe --host edge.example.com --port 2087

# لینک HTTPS عادی یا CDN
gotunnel probe --url https://cdn.example.com
gotunnel probe https://cdn.example.com/health

# پروب دو طرفه شبیه iperf: هر دو نقش را روشن کنید تا همدیگر را سبک و سنگین تست کنند.
# اگر تانل همان پورت را گرفته، اول تانل را متوقف کنید. تست ICMP به root نیاز دارد.
# روی Edge:
gotunnel probe edge --port 2087 --peer 203.0.113.10
# روی Exit:
gotunnel probe exit --port 2087 --peer 198.51.100.20

# تست HTTPS دو طرفه از پشت CDN. CDN باید مسیر /probe/* را به پورت پروب طرف مقابل بفرستد.
gotunnel probe edge --port 2087 --peer 203.0.113.10 --https-url https://cdn.example.com
```

```yaml
# جایگزین رمزشده ICMP (روی هر دو سمت به root یا CAP_NET_RAW نیاز دارد)
link:
  topology: reverse
  transport: icmp
```

```yaml
# زیرساخت HTTPS: هم اتصال مستقیم و هم عبور از CDN
# مسیر پیش‌فرض reverse+tls را عوض نکنید مگر اینکه HTTPS/CDN لازم باشد.
link:
  topology: reverse
  transport: https
  http_path: "/api/v1/session"
# در Exit می‌توان server.addr را روی دامنه CDN گذاشت:
#   addr: "cdn.example.com:443"
```

```yaml
# توپولوژی مستقیم: Exit گوش می‌دهد و Edge به Exit شماره می‌گیرد
# Edge:
link:
  topology: direct
  transport: tls
  peer_addr: "exit.example.com:2087"
```

راه‌اندازی متناظر:

```bash
sudo gotunnel init edge --tunnel-port 2087 --transport icmp
sudo gotunnel init edge --tunnel-port 443 --transport https
sudo gotunnel init edge --tunnel-port 2087 --topology direct --peer-addr exit.example.com:2087
```

ICMP ابتدا یک استریم رمزشده و قابل‌اطمینان می‌سازد و بعد همان نشست TLS 1.3 + ECH + EKM-HMAC اجرا می‌شود. پهنای‌باند ICMP کمتر از TCP است و باید به‌عنوان مسیر پشتیبان استفاده شود. HTTPS از دست‌تکانی TLS معمولی به‌همراه استریم‌های جدا HTTP استفاده می‌کند (GET برای دریافت، POST ترتیبی برای ارسال) تا همان حالت هم مستقیم و هم پشت CDN کار کند. حالت مستقیم وقتی مفید است که شنونده عمومی باید روی Exit باشد و Edge فقط بتواند خروجی بگیرد.

## راه‌اندازی سریع

### ۱. مقداردهی اولیه Edge

این دستور کلیدهای ECH، گواهی TLS داخلی خودامضا (`inner.crt` و `inner.key`)، فایل `/etc/gotunnel/edge.yaml` و توکن اتصال (`GTK1.`) را تولید می‌کند. تمام پرچم‌های `--public-host`، `--outer-sni`، `--decoy-tls`، `--out` و `--forward` اختیاری هستند و با مقادیر پیش‌فرض هوشمند کار می‌کنند:

```bash
# راه‌اندازی سریع و حداقلی: تشخیص خودکار IP عمومی، استفاده از www.cloudflare.com،
# ذخیره در /etc/gotunnel/edge.yaml و افزودن قانون پیش‌فرض 0.0.0.0:443 -> 127.0.0.1:443
sudo gotunnel init edge --tunnel-port 2087
```

یا در صورت نیاز می‌توانید میزبان، سرور استتاری و قوانین فوروارد را به‌صورت دستی تعیین کنید:

```bash
sudo gotunnel init edge \
  --public-host edge.example.com \
  --tunnel-port 2087 \
  --decoy-tls www.cloudflare.com:443 \
  --outer-sni www.cloudflare.com \
  --inner-sni tunnel.internal \
  --forward 'ssh=0.0.0.0:2222->127.0.0.1:22' \
  --forward-range 'apps=0.0.0.0:20000-20099->127.0.0.1:20000-20099' \
  --out /etc/gotunnel/edge.yaml
```

> **نکته مهم درباره نقل‌قول در شل:** مقادیر `--forward` و `--forward-range` که شامل `->` هستند، همیشه باید درون تک‌کوتیشن (`'...'`) قرار بگیرند. در `bash` و `zsh`، اگر علامت `>` بدون کوتیشن نوشته شود، شل آن را به‌عنوان تغییر مسیر خروجی (output redirection) تفسیر می‌کند، آرگومان را برش می‌دهد و یک فایل خالی در پوشه جاری می‌سازد.

برای بررسی محتوای توکن اتصال (کلید محرمانه به‌طور خودکار پوشانده می‌شود):

```bash
gotunnel token decode 'GTK1.<payload>'
```

### ۲. مقداردهی اولیه Exit با توکن اتصال

```bash
gotunnel init exit \
  --token 'GTK1.<payload>' \
  --pool-size 12 \
  --fingerprint chrome \
  --tls-engine utls \
  --out /etc/gotunnel/exit.yaml
```

دستور `gotunnel init exit` به‌طور پیش‌فرض مقدار `tls.insecure_skip_verify: true` را در فایل `exit.yaml` ثبت می‌کند تا Exit بدون نیاز به ویرایش دستی به گواهی خودامضای Edge متصل شود.

### ۳. اجرای Edge و Exit

```bash
# روی سرور Edge
gotunnel edge -c /etc/gotunnel/edge.yaml

# روی سرور Exit
gotunnel exit -c /etc/gotunnel/exit.yaml
```

### ۴. پایش زنده تانل و پینگ درون‌تانلی

```bash
# داشبورد زنده ترمینال با بروزرسانی خودکار (در صورت وجود یک نمونه فعال، به‌طور خودکار انتخاب می‌شود)
gotunnel status --watch
gotunnel status edge-2087 --watch --interval 1s

# نمایش جدول سلامت نشست‌های استخر و جزئیات پورت‌های فعال در بازه‌ها
gotunnel status edge-2087 --verbose

# خروجی JSON برای اسکریپت‌ها (یا جریان NDJSON همراه با --watch --json)
gotunnel status edge-2087 --json
gotunnel status edge-2087 --watch --json

# سنجش تأخیر سرتاسری مسیر داده از درون تانل رمزنگاری‌شده
gotunnel ping edge-2087 -n 5 -i 1s

# آزمایش همه نشست‌های فعال استخر به صورت مجزا
gotunnel ping edge-2087 --all-sessions

# بررسی دسترس‌پذیری TCP مقصدهای تنظیم‌شده از سمت Exit
gotunnel ping edge-2087 --targets
```

### ۵. بهینه‌سازی TCP کرنل لینوکس (`gotunnel tune`)

GoTunnel هنگام اجرای سرویس‌های `edge` و `exit` هرگز تنظیمات کرنل را به‌طور خودکار تغییر نمی‌دهد. برای فعال‌سازی BBR، صف‌بندی FQ، بافرهای سوکت ۱۶ مگابایتی، MTU probing و غیرفعال‌سازی `tcp_slow_start_after_idle` روی لینوکس (پیشنهادی روی هر دو سرور Edge و Exit):

```bash
# اعمال تنظیمات برگشت‌پذیر در /etc/sysctl.d/99-gotunnel.conf
sudo gotunnel tune

# بررسی فقط‌خواندنی وضعیت فعلی sysctl و ulimit -n
gotunnel tune --check

# بازگردانی با حذف فایل‌های تنظیمات GoTunnel و بارگذاری مجدد sysctl --system
sudo gotunnel tune --revert
```

## راهنمای پارامترها

> **توصیه‌های تنظیم استخر اتصال در محیط عملیاتی:**
> - **مقدار پیشنهادی `pool.size`:** برای بار کاری معمول از `12` استفاده کنید و برای سرورهای با هم‌زمانی بالا یا لینک‌های WAN پرتأخیر و پراختلال آن را به **`24`** افزایش دهید (نقطه بهینه؛ بالاتر از ۲۴ تا ۳۲ بازدهی کاهشی دارد). در محیط عملیاتی از مقدار `1` پرهیز کنید.
> - **تنظیم `edge.pool.max_connections` برای چرخش اتصال:** همواره `max_connections` را دست‌کم **۲ تا ۳ برابر `exit.pool.size`** قرار دهید (مثلاً `max_connections: 64` هنگام `pool.size: 24`) تا نشست‌های در حال تخلیه (make-before-break) که استریم‌های طولانی دارند، مانع برقراری نشست‌های جایگزین نشوند.

### پارامترهای Edge (`edge.yaml` و `init edge`)

| پرچم CLI | کلید YAML | توضیح |
| :--- | :--- | :--- |
| `--public-host` | `listen.public_host` | *(اختیاری)* آدرس IP عمومی یا دامنه سرور Edge که در توکن `GTK1.` ثبت می‌شود. در صورت وارد نکردن، IPv4 عمومی سرور به‌طور خودکار تشخیص داده می‌شود (ابتدا از کارت‌های شبکه محلی و سپس از طریق استعلام کوتاه‌مدت HTTPS). |
| `--tunnel-port` | `listen.tunnel_addr` | *(اختیاری)* پورت عمومی TCP که Edge روی آن منتظر اتصال‌های Exit می‌ماند (پیش‌فرض `443` روی `[::]:<port>`). اگر از قانون فوروارد پیش‌فرض پورت `443` استفاده می‌کنید، پورت دیگری مانند `2087` انتخاب کنید. |
| `--outer-sni` | `tls.outer_sni` | *(اختیاری)* نام دامنه بیرونی (SNI آشکار) در بسته ECH outer ClientHello که روی شبکه دیده می‌شود (پیش‌فرض `www.cloudflare.com`). |
| `--inner-sni` | `tls.inner_sni` | *(اختیاری)* نام دامنه درونی و رمزنگاری‌شده در ECH inner ClientHello (پیش‌فرض `tunnel.internal`). این مقدار برای ناظران میانی قابل مشاهده نیست و با گواهی داخلی Edge تطبیق داده می‌شود. |
| `--decoy-tls` | `decoy.tls_addr` | *(اختیاری)* **استتار مرحله اول (لایه ۴)** با قالب `host:port`. به‌طور پیش‌فرض برابر `<outer-sni>:443` (`www.cloudflare.com:443`) تنظیم می‌شود. پروب‌های غیر-TLS یا فاقد ECH مستقیماً در لایه TCP به این سرور TLS منتقل می‌شوند و نیازی به وب‌سرور محلی نیست. |
| `--decoy-http` | `decoy.http_upstream` | *(اختیاری)* **استتار مرحله دوم (لایه ۷)** با قالب `http://host:port`. اتصال‌هایی که رمزگشایی ECH، بررسی `inner_sni` یا احراز هویت HMAC آن‌ها ناموفق باشد، بدون برگرداندن خطا به این سرور HTTP هدایت می‌شوند. |
| `--forward` | `forwards[]` | *(اختیاری)* قانون فوروارد تک‌پورت (تکرارپذیر): `'name=listen_ip:port->target_host:port'`. اگر هیچ‌کدام از `--forward` و `--forward-range` وارد نشود، قانون پیش‌فرض `default-443` (`0.0.0.0:443 -> 127.0.0.1:443`) به‌طور خودکار افزوده می‌شود. |
| `--forward-range` | `forwards[]` | *(اختیاری)* قانون فوروارد بازه پورت (تکرارپذیر): `'name=listen_ip:start-end->target_host:start-end'`، حالت یک‌به‌یک `'name=listen_ip:start-end->target_host'` یا حالت تجمیع `'name=listen_ip:start-end->target_host:port'`. |
| `--out` / `-o` | *(مسیر فایل)* | *(اختیاری)* مسیر ذخیره فایل YAML. پیش‌فرض برای `init edge` برابر `/etc/gotunnel/edge.yaml` و برای `init exit` برابر `/etc/gotunnel/exit.yaml` است و پوشه والد به‌صورت خودکار ساخته می‌شود. |

### الگوهای تعریف قوانین فوروارد (`forwards[]`)

```yaml
forwards:
  # ۱. تک‌پورت
  - name: "ssh"
    listen: "0.0.0.0:2222"
    target: "127.0.0.1:22"

  # ۲. بازه پیوسته یک‌به‌یک با حذف چند پورت خاص
  - name: "app-range-100"
    listen_ip: "0.0.0.0"
    listen_range: "20000-20099"
    target_host: "127.0.0.1"
    target_range: "20000-20099"
    exclude_ports: [20013, 20042]

  # ۳. بازه با نگاشت متفاوت همراه با PROXY Protocol v2 (انتقال IP واقعی کاربر به سرویس مقصد)
  - name: "shifted-services"
    listen_ip: "0.0.0.0"
    listen_range: "30000-30049"
    target_host: "127.0.0.1"
    target_range: "10000-10049"
    proxy_protocol: true

  # ۴. تجمیع چندپورت به یک پورت (fan-in)
  - name: "ingress-fan-in"
    listen_ip: "0.0.0.0"
    listen_range: "40000-40019"
    target_host: "127.0.0.1"
    target_range: "8080"
```

- **`exclude_ports`**: پورت‌های مشخصی را از یک `listen_range` کنار می‌گذارد بدون آنکه نیاز به شکستن قانون باشد.
- **`proxy_protocol: true`**: پیش از ارسال داده‌های برنامه، یک سرآیند دودویی **PROXY Protocol v2** شامل IP و پورت اصلی کاربر اضافه می‌کند (سرویس مقصد باید از PROXY Protocol v2 پشتیبانی کند).

### پارامترهای Exit (`exit.yaml` و `init exit`)

| پرچم CLI | کلید YAML | توضیح |
| :--- | :--- | :--- |
| `--pool-size` | `pool.size` | تعداد اتصال‌های مالتی‌پلکس‌شده پایدار به سرور Edge (پیش‌فرض **`12`**؛ مقدار پیش‌فرض `pool.max_connections` در Edge برابر `24` است تا فضای دو برابری برای چرخش اتصال‌ها فراهم باشد؛ اسلات اول بلافاصله و بقیه با تأخیر پلکانی ۱۰۰ تا ۵۰۰ میلی‌ثانیه متصل می‌شوند). بازه‌های پیشنهادی: **`۴ تا ۶`** برای مصرف سبک و شخصی، **`۸ تا ۱۲`** برای سرورهای شلوغ و چندکاربره، و **`۱۲ تا ۱۶`** برای ترافیک سنگین یا لینک‌های با تأخیر بالا. |
| `--mux` | `pool.mux` | موتور مالتی‌پلکسر: **`smux`** (`smux` نسخه ۲؛ بافر دریافت ۸ مگابایت، بافر هر استریم ۱ مگابایت، حداکثر اندازه فریم ۳۲ کیلوبایت). |
| *(پیکربندی)* | `pool.rotation_min_age` / `rotation_max_age` | بازه چرخش آرام و خودکار اتصال‌های استخر (پیش‌فرض `20m` تا `60m`؛ برای غیرفعال کردن هر دو را `0s` بگذارید). ابتدا اتصال جایگزین برقرار و سپس نشست قدیمی بدون قطع استریم‌های فعال تخلیه می‌شود. |
| `--tls-engine` | `tls.engine` | **`utls`** (پیش‌فرض؛ شبیه‌سازی اثر انگشت TLS مرورگرها) یا **`stdlib`** (TLS 1.3 استاندارد Go؛ جایگزین ساده‌تر در صورت بروز ناسازگاری با یک اثر انگشت خاص). |
| `--fingerprint` | `tls.fingerprint` | اثر انگشت مرورگر هنگام استفاده از `tls.engine: utls`: یکی از مقادیر `chrome` (پیش‌فرض)، `firefox`، `safari` یا `randomized` (یک پروفایل مرورگر را هنگام شروع انتخاب می‌کند و در کل عمر فرایند ثابت نگه می‌دارد). |
| *(تنظیم خودکار)* | `tls.insecure_skip_verify` | در خروجی `gotunnel init exit` به‌طور پیش‌فرض `true` است؛ زیرا `gotunnel init edge` یک گواهی خودامضا برای `inner_sni` می‌سازد. **چرا این تنظیم امن است؟** اصالت طرفین همچنان از طریق کلیدهای ایستای ECH و احراز هویت متقابل HMAC-SHA256 متصل به EKM (استاندارد RFC 5705) با کلید محرمانه مشترک تضمین می‌شود و مهاجم بدون دانستن کلید مشترک نمی‌تواند نشست برقرار کند. تنها در صورتی این گزینه را `false` کنید که برای `inner_sni` گواهی معتبر صادرشده از یک CA نصب کرده باشید. |

### پارامترهای تاب‌آوری و محدودیت‌های ضدسوءاستفاده (`resilience` و `limits`)

| کلید YAML | مقدار پیش‌فرض | توضیح |
| :--- | :--- | :--- |
| `resilience.suspect_after` | `8s` | پس از این مدت بدون ترافیک ورودی، استریم جدیدی به نشست اختصاص نمی‌یابد ولی استریم‌های فعال باز می‌مانند (با اولین ترافیک ورودی بلافاصله به حالت سالم برمی‌گردد). |
| `resilience.dead_after` | `25s` | در صورت نبود هیچ ترافیک ورودی در این مدت، نشست مرده تلقی و بسته می‌شود. |
| `resilience.heartbeat_min_interval` / `max_interval` | `2s` / `5s` | بازه تصادفی ارسال ضربان کانال کنترل (هر پینگ و پونگ همراه با padding تصادفی ارسال می‌شود). |
| `resilience.grace_period` | `10s` *(Edge)* | مدت‌زمانی که Edge اتصال‌های ورودی جدید را هنگام قطع موقت Exit در صف `GraceQueue` نگه می‌دارد تا پیش از رد کردن آن‌ها فرصت بازاتصال فراهم شود. |
| `resilience.grace_queue_size` | `256` *(Edge)* | حداکثر تعداد اتصال‌های ورودی منتظر در صف هنگام قطع موقت تانل. |
| `resilience.tcp_user_timeout` | `30s` | تنظیم `TCP_USER_TIMEOUT` در لینوکس برای تشخیص سوکت‌های قطع‌شده بدون قطع کاذب روی لینک‌های پراختلال. |
| `resilience.tcp_keepalive_idle` / `interval` / `count` | `15s` / `5s` / `3` | بسته‌های keepalive در سطح سیستم‌عامل برای جلوگیری از قطع اتصال‌های بیکار توسط NAT و فایروال. |
| `resilience.smux_keepalive_interval` / `timeout` | `10s` / `30s` | بازه ارسال پینگ مالتی‌پلکسر و مهلت تشخیص نشست مرده (همواره دست‌کم برابر `dead_after + 5s` تنظیم می‌شود). |
| `auth.max_clock_skew` | `120s` *(Edge)* | حداکثر اختلاف ساعت مجاز بین Edge و Exit برای برچسب زمان احراز هویت EKM-HMAC. |
| `limits.max_unauth_conns` | `64` *(Edge)* | حداکثر تعداد هم‌زمان اتصال‌های احراز هویت‌نشده یا پروب‌های decoy روی پورت تانل Edge. |
| `limits.max_conns_per_port` | `2048` *(Edge)* | حداکثر تعداد اتصال‌های هم‌زمان ورودی به ازای هر پورت فورواردشده. |
| `limits.max_conns_per_ip` | `128` *(Edge)* | حداکثر تعداد اتصال‌های هم‌زمان ورودی به ازای هر IP مبدا (مقدار `0` محدودیت به ازای IP را غیرفعال می‌کند). |

برای مشاهده نمونه کامل و مستندشده پیکربندی، فایل‌های `configs/edge.example.yaml` و `configs/exit.example.yaml` را ببینید.

## ثبت لاگ (Logging)

GoTunnel از لاگ ساختاریافته (`log/slog`) و چرخش خودکار فایل لاگ از طریق `lumberjack` پشتیبانی می‌کند.

### تنظیمات بخش `logging`

| کلید | مقادیر / پیش‌فرض | توضیح |
| :--- | :--- | :--- |
| `level` | `debug`، `info` *(پیش‌فرض)*، `warn`، `error` | حداقل سطح ثبت لاگ. برای استفاده عادی `info` مناسب است و برای بررسی خطاهای دقیق اتصال یا استریم می‌توان از `debug` استفاده کرد. |
| `format` | `json` *(پیش‌فرض)*، `text` | قالب `json` برای ابزارهای جمع‌آوری لاگ (`journald`، Loki، ELK) و قالب `text` برای خوانایی سریع در ترمینال. |
| `file` | `""` *(خروجی `stderr`)* | مسیر اختیاری فایل لاگ (مثلاً `/var/log/gotunnel/edge.log`). با تعیین این مسیر، چرخش خودکار فعال می‌شود. |
| `max_size_mb` | `50` | حداکثر حجم فایل لاگ (بر حسب مگابایت) پیش از چرخش. |
| `max_backups` | `5` | حداکثر تعداد فایل‌های آرشیو قدیمی که نگهداری می‌شوند. |
| `max_age_days` | `14` | حداکثر مدت نگهداری فایل‌های چرخش‌یافته بر حسب روز. |
| `compress` | `false` *(یا `true`)* | فشرده‌سازی فایل‌های قدیمی با gzip. |

### تغییر قالب لاگ بین `text` و `json`

خروجی خوانا برای ترمینال (`text`):

```yaml
logging:
  level: "info"
  format: "text"
```

خروجی JSON همراه با چرخش خودکار فایل:

```yaml
logging:
  level: "info"
  format: "json"
  file: "/var/log/gotunnel/edge.log"
  max_size_mb: 50
  max_backups: 5
  max_age_days: 14
  compress: true
```

### نمونه لاگ‌های سالم در سطح `INFO`

در سمت Edge، هنگام شروع یک خلاصه پیکربندی، یک خط به ازای هر قانون فوروارد (حتی برای بازه‌های ۱۰۰پورتی) و پس از اتصال Exit پیام `tunnel UP` ثبت می‌شود:

```text
INFO GoTunnel Edge started version=v0.1.1 commit=de2bdb7 mode=edge tunnel_addr=[::]:443 mux=smux outer_sni=www.cloudflare.com inner_sni=tunnel.internal grace_period=10s grace_queue_size=256 admin_socket=/run/gotunnel/edge.sock
INFO listening forward rule: ssh (0.0.0.0:2222 -> 127.0.0.1:22)
INFO listening forward rule: apps (0.0.0.0:20000-20099 -> 127.0.0.1:20000-20099, 100 ports)
INFO waiting for Exit node to connect tunnel_addr=[::]:443
INFO tunnel UP: Exit connected session_id=sess-1 healthy_sessions=1 remote_addr=203.0.113.10:51234 role=control
INFO synced forward rules to Exit rule_count=2 total_ports=101
```

در سمت Exit، راه‌اندازی سالم و آماده شدن کامل استخر به شکل زیر دیده می‌شود:

```text
INFO GoTunnel Exit started version=v0.1.1 commit=de2bdb7 mode=exit server_addr=edge.example.com:443 pool_size=8 tls_engine=utls fingerprint=chrome mux=smux admin_socket=/run/gotunnel/exit.sock
INFO connecting to Edge server_addr=edge.example.com:443 pool_target=8
INFO tunnel UP: connected to Edge server_addr=edge.example.com:443 healthy=1/8
INFO tunnel pool ready healthy=8/8 mux=smux tls_engine=utls
INFO synced forward rules from Edge rule_count=2 total_ports=101
```

در صورت قطع موقت اتصال یا در دسترس نبودن Edge، هر دو سمت تغییر وضعیت را با سطح `WARN` (مانند `tunnel degraded` و `tunnel DOWN`) و به‌صورت خلاصه‌های ۱۵ثانیه‌ای با محدودیت نرخ ثبت می‌کنند تا ترمینال با خطاهای تکراری پر نشود.

## مدیریت سرویس‌ها (`gotunnel svc`)

می‌توانید یک یا چند نمونه Edge و Exit را به‌طور مستقیم از طریق CLI (`gotunnel service` یا نام کوتاه `gotunnel svc`) روی `systemd` نصب و مدیریت کنید. برای هر نمونه مسیرهای مجزا و بدون تداخل (`/etc/gotunnel/<name>.yaml`، `/run/gotunnel/<name>.sock`، `/var/log/gotunnel/<name>.log` و `/etc/gotunnel/<name>-inner.{crt,key}`) ساخته می‌شود و سرویس‌ها از `Type=notify`، بررسی تداخل پورت و کد خروج `78` برای جلوگیری از حلقه ریستارت روی پیکربندی نامعتبر پشتیبانی می‌کنند.

```bash
# ساخت پیکربندی و نصب و اجرای یک‌مرحله‌ای (نام‌گذاری خودکار edge-2087 و edge-2088)
sudo gotunnel init edge --tunnel-port 2087 --forward 'p8443=0.0.0.0:8443->127.0.0.1:8443' --install
sudo gotunnel init edge --tunnel-port 2088 --forward 'p9443=0.0.0.0:9443->127.0.0.1:9443' --install

# یا راه‌اندازی نمونه Exit (نام خودکار exit-<edge-host>-<port> یا نام دلخواه با --name)
sudo gotunnel init exit --token 'GTK1.<payload>' --name exit-eu --install

# نصب یک فایل پیکربندی موجود به‌عنوان سرویس systemd
sudo gotunnel svc install -c /etc/gotunnel/edge-2087.yaml

# دستورهای روزمره (نام‌های کوتاه: ls، st، l، rs، rm)
gotunnel svc ls                         # فهرست همه سرویس‌های نصب‌شده (فعال و متوقف)
gotunnel svc st edge-2087               # وضعیت systemd + خلاصه زنده سوکت ادمین
gotunnel status edge-2087               # مشاهده وضعیت هوشمند (انتخاب خودکار در صورت تک‌سوکت فعال)
gotunnel svc logs edge-2087 -f          # مشاهده زنده لاگ‌های journalctl (پیش‌فرض ۱۰۰ خط آخر)
sudo gotunnel svc rs edge-2087          # ریستارت یک سرویس (یا `svc rs all` و `svc stop all`)
sudo gotunnel svc rm edge-2087 --purge  # توقف، غیرفعال‌سازی و حذف سرویس و فایل‌های غیرمشترک
```

## ساخت از کد منبع و انتشار نسخه در GitHub

```bash
make lint        # بررسی gofmt و go vet
make test        # اجرای تست‌ها با go test -race -count=1 ./...
make build       # ساخت باینری ایستا با CGO_ENABLED=0
make cross-build # ساخت باینری‌های linux/amd64 و linux/arm64 در پوشه dist/
```

برای انتشار خودکار نسخه لینوکس از طریق `.github/workflows/release.yml`:

```bash
git push origin main
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```
