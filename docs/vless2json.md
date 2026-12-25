# vless2json.sh

[English version](en/vless2json.md)

`vless2json.sh` — встроенный protocol-aware конвертер проекта для `WATCHDOG`.

Скрипт входит в пакет и устанавливается в:

- `/usr/bin/vless2json.sh`

Это штатный конвертер по умолчанию для `watchdog_vless2json`. Его задача простая:

1. прочитать файл со ссылками;
2. взять первую валидную proxy-ссылку;
3. распарсить ссылку;
4. подставить её значения в JSON/JSONC-шаблон;
5. вывести итоговый JSON в `stdout`.

## Использование

```sh
vless2json.sh -r /etc/tproxy-manager/watchdog.links -t /etc/tproxy-manager/watchdog-outbound.template.jsonc
```

Обязательные аргументы:

- `-r <links_file>` — файл со ссылками;
- `-t <template_file>` — JSON/JSONC-шаблон.

Справка:

```sh
vless2json.sh --help
```

## Поведение

Скрипт:

- игнорирует пустые строки;
- игнорирует строки, начинающиеся с `#`;
- поддерживает строки вида `vless://...`, `hysteria2://...`, `hy2://...`, `vmess://...`, `trojan://...`, `ss://...` и вариант `link # comment`;
- использует первую валидную proxy-ссылку из файла;
- читает шаблон как JSONC;
- удаляет комментарии из шаблона перед разбором;
- печатает на выходе уже чистый JSON.

Это осознанное поведение. Для `WATCHDOG` при тестировании и применении всегда используется временный файл с одной ссылкой, поэтому пакетный конвертер не пытается “склеивать” несколько ссылок в один multi-outbound конфиг.

## Формат links_file

Поддерживаются строки:

```txt
vless://uuid@example.com:443?...#Comment
hysteria2://password@example.com:443/?sni=example.com#Comment
```

или

```txt
vless://uuid@example.com:443?... # Comment
hy2://password@example.com:443/?sni=example.com # Comment
```

Внешний комментарий после ` space # space ` используется только как fallback, если внутри самой ссылки нет `#fragment`.

## Поддерживаемые поля VLESS

Из ссылки извлекаются:

- `address`
- `port`
- `uuid`
- `encryption`
- `flow`
- `type` / `network`
- `security`
- `sni` / `serverName`
- `fp` / `fingerprint`
- `pbk` / `publicKey`
- `sid` / `shortId`
- `spx` / `spiderX`
- `headerType`
- `path`
- `host`
- `authority`
- `serviceName`
- `mode`
- `allowinsecure`
- `alpn`
- `#fragment` как `remarks`

## Транспорты VLESS

Стандартный шаблон описывает только REALITY поверх TCP. Для остальных ссылок конвертер добавляет в `streamSettings` то, чего в шаблоне нет:

- `wsSettings`, `httpupgradeSettings`, `grpcSettings` или `xhttpSettings` по полю `type`, с `path`, `host`, `serviceName`, `authority`, `mode` и `extra` из ссылки;
- `tlsSettings` при `security=tls`: SNI, `fp`, `alpn`, `pcs` и, для Xray старше 26, `allowInsecure`;
- запрос HTTP-заголовка при `headerType=http`.

Блок, который в шаблоне уже есть, не меняется. Если шаблон сам задаёт другой `network` или `security`, не добавляется ничего. Ссылки REALITY поверх TCP эта обработка не затрагивает.

Если в ссылке есть `encryption=mlkem768x25519plus…`, оно заменяет `none` из шаблона. Нужен Xray 25.8.29 или новее. Для старой версии и для испорченного значения конвертер завершается с кодом 3 и пишет причину. Другие значения `encryption` не используются, остаётся `none`.

## Поддерживаемые поля Hysteria 2

Из ссылок `hysteria2://` и `hy2://` извлекаются:

- `auth`
- `address`
- `port`, по умолчанию `443`
- `sni`
- `insecure`
- `pinSHA256`
- `ech`
- `alpn`
- `obfs`
- `obfs-password`
- `#fragment` как `remarks`

Для Xray генерируется outbound `protocol: hysteria` с `settings.version = 2` и `streamSettings.network = "hysteria"`. Минимальная рекомендуемая версия Xray для HY2 — `v26.3.27+`.
URI-поля `pinSHA256`, `ech` и `alpn` преобразуются в Xray TLS-поля `pinnedPeerCertSha256`, `echConfigList` и `alpn`.
Параметр `insecure` распознаётся для совместимости URI, но стандартный HY2-шаблон его не применяет: в актуальном Xray `allowInsecure` удалён, вместо него нужно указывать `pinSHA256`.

## VMess, Trojan и Shadowsocks

Для этих ссылок outbound строится целиком, шаблон только задаёт ему место плейсхолдером `__OUTBOUND__`. Служебный шаблон пакета: `/usr/share/tproxy-manager/watchdog-generic-outbound.template.jsonc`. Кроме `__OUTBOUND__` в нём доступны `__REMARKS__`, `__ADDRESS__` и `__PORT__`.

- `vmess://` принимается в виде base64 JSON и в виде `vmess://uuid@host:port?...`.
- `ss://` принимается в виде SIP002 и в старом виде, где в base64 закодирована вся ссылка.
- `allowInsecure` пишется только для Xray старше 26. Для Xray 26 используется `pcs`, SHA-256 сертификата сервера.

Если Xray не может выполнить ссылку (TUIC, AnyTLS, плагин Shadowsocks, транспорт H2, mKCP или QUIC) или она испорчена, конвертер завершается с кодом 3 и пишет причину в stderr строкой `skipping link: ...`.

## Плейсхолдеры шаблона

В шаблоне поддерживаются такие плейсхолдеры:

- `__REMARKS__`
- `__ADDRESS__`
- `__HOST__`
- `__PORT__`
- `__UUID__`
- `__USER_ID__`
- `__ENCRYPTION__`
- `__FLOW__`
- `__NETWORK__`
- `__TYPE__`
- `__SECURITY__`
- `__SERVER_NAME__`
- `__SNI__`
- `__FINGERPRINT__`
- `__FP__`
- `__PUBLIC_KEY__`
- `__PBK__`
- `__SHORT_ID__`
- `__SID__`
- `__SPIDER_X__`
- `__HEADER_TYPE__`
- `__PATH__`
- `__WS_PATH__`
- `__HOST_HEADER__`
- `__AUTHORITY__`
- `__SERVICE_NAME__`
- `__MODE__`
- `__ALLOW_INSECURE__`
- `__ALLOW_INSECURE_BOOL__`
- `__ALPN__`
- `__ALPN_ARRAY__`

Для HY2 дополнительно доступны:

- `__AUTH__`
- `__HY2_AUTH__`
- `__PORT_RAW__`
- `__PIN_SHA256__`
- `__PINNED_PEER_CERT_SHA256__`
- `__ECH__`
- `__ECH_CONFIG_LIST__`
- `__HY2_ALPN_ARRAY__`
- `__OBFS__`
- `__OBFS_PASSWORD__`
- `__HY2_HYSTERIA_SETTINGS__`
- `__HY2_TLS_SETTINGS__`
- `__HY2_UDPMASKS__`
- `__HY2_STREAM_SETTINGS__`

## Типы подстановки

Если строка шаблона равна плейсхолдеру целиком, конвертер подставляет типизированное значение:

- `__PORT__` превращается в число;
- `__ALLOW_INSECURE_BOOL__` превращается в boolean;
- `__ALPN_ARRAY__` и `__HY2_ALPN_ARRAY__` превращаются в массив строк.
- `__HY2_STREAM_SETTINGS__`, `__HY2_HYSTERIA_SETTINGS__`, `__HY2_TLS_SETTINGS__` и `__HY2_UDPMASKS__` превращаются в JSON-объекты или массивы.

Если плейсхолдер встроен внутрь другой строки, подстановка выполняется как текстовая.

Пример:

```json
{
  "remarks": "__REMARKS__",
  "port": "__PORT__",
  "tls": "__SECURITY__",
  "label": "Node: __REMARKS__"
}
```

Результат:

```json
{
  "remarks": "My node",
  "port": 443,
  "tls": "reality",
  "label": "Node: My node"
}
```

## Базовый шаблон

Пакет поставляет seed-шаблоны:

- `/usr/share/tproxy-manager/watchdog-outbound.template.jsonc`
- `/usr/share/tproxy-manager/watchdog-hysteria-outbound.template.jsonc`

При первом установочном прогоне он копируется в:

- `/etc/tproxy-manager/watchdog-outbound.template.jsonc`
- `/etc/tproxy-manager/watchdog-hysteria-outbound.template.jsonc`

Этот шаблон включает:

- основной `vless` outbound с `tag: proxy`;
- основной `hysteria` outbound с `tag: proxy` для HY2-шаблона;
- `freedom` outbound `direct`;
- `blackhole` outbound `block`.

Редактировать рабочую копию нужно в `/etc/tproxy-manager`, а не в `/usr/share`.

## Форма VLESS и версия Xray

Xray 26.12.22 не принимает вложенную форму `settings.vnext`, а версии старше 25.9.11 не знают плоскую (`address`, `port`, `id` прямо в `settings`). Шаблон менять не нужно: конвертер спрашивает у установленного Xray версию и печатает подходящую форму.

| Версия Xray | Что печатается |
| --- | --- |
| старше 25.9.11 | вложенная форма |
| от 25.9.11 до 26.12.21 | форма из шаблона |
| 26.12.22 и новее | плоская форма |

VMess, Trojan и Shadowsocks печатаются во вложенной форме, а для 26.12.22 и новее в плоской.

Если Xray не найден, форма из шаблона остаётся как есть. Версию можно задать вручную переменной `XRAY_VERSION`. Подключение с несколькими серверами или пользователями в `vnext` не переводится: плоской формы для него нет.

Блокирующий outbound `blackhole` в Xray 26.12.22 объявлен устаревшим. Для этой версии и новее конвертер печатает `freedom` с блокирующим правилом `firewall`, для старых оставляет `blackhole`. Поле `redirect: 127.0.0.1:1` в новой форме страхует: старый Xray не знает `firewall` и без него отправил бы заблокированный трафик напрямую.

## Ограничения

- Встроенный конвертер не удаляет автоматически “лишние” блоки из шаблона. Недостающие блоки транспорта и TLS он добавляет сам, см. «Транспорты VLESS».
- Если в `links_file` несколько ссылок, используется только первая валидная.
- Если нужен другой формат генерации, можно переопределить `watchdog_vless2json` на свой скрипт.

## Связь с Watchdog

`WATCHDOG` использует `vless2json.sh` в двух местах:

1. для генерации рабочего `OUTBOUND_FILE`;
2. для генерации временного test-instance конфига.

Поэтому для штатной работы `WATCHDOG` пакетный `vless2json.sh`, outbound-шаблон и test-template должны быть согласованы между собой.
