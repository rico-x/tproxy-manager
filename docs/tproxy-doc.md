# TPROXY engine: low-level reference

[English version](en/tproxy-doc.md)

Этот документ описывает низкоуровневый TPROXY-движок проекта:

- `/usr/bin/tproxy-manager.sh`
- `/etc/init.d/tproxy-manager`

Пользовательская LuCI-документация, описание вкладок `XRAY`, `MIHOMO`, `Обновление геобаз` и `WATCHDOG` находятся в [README.md](../README.md).

## Назначение

`tproxy-manager.sh` настраивает прозрачный перехват трафика через `nftables` и policy routing на OpenWrt. Скрипт:

- управляет таблицей `nftables`;
- создаёт и удаляет `ip rule` и `ip route`;
- использует UCI-пакет `tproxy-manager`;
- работает с файлами списков из `/etc/tproxy-manager`.

Поддерживаются:

- IPv4 и IPv6;
- режимы портов `bypass` и `only`;
- фильтрация по исходным адресам `off`, `only`, `bypass`;
- отдельные `fwmark` и routing table для TCP и UDP.

## Основные файлы

UCI:

- `/etc/config/tproxy-manager`

Исполняемые файлы:

- `/usr/bin/tproxy-manager.sh`
- `/etc/init.d/tproxy-manager`

Списки:

- `/etc/tproxy-manager/tproxy-manager.ports`
- `/etc/tproxy-manager/tproxy-manager.v4`
- `/etc/tproxy-manager/tproxy-manager.v6`
- `/etc/tproxy-manager/tproxy-manager.src4.only`
- `/etc/tproxy-manager/tproxy-manager.src6.only`
- `/etc/tproxy-manager/tproxy-manager.src4.bypass`
- `/etc/tproxy-manager/tproxy-manager.src6.bypass`

## Требования

- OpenWrt с `nftables`
- `ip-full`
- `kmod-nft-tproxy`
- `kmod-nft-socket`
- root-доступ

Пакетные зависимости задаются в [pkg/tproxy-manager/CONTROL/control](../pkg/tproxy-manager/CONTROL/control).

## Быстрый старт

Запуск через init.d:

```sh
/etc/init.d/tproxy-manager start
```

Остановка:

```sh
/etc/init.d/tproxy-manager stop
```

Проверка состояния:

```sh
/etc/init.d/tproxy-manager status
```

Диагностика:

```sh
/etc/init.d/tproxy-manager diag
```

Прямой вызов backend-скрипта:

```sh
/usr/bin/tproxy-manager.sh start
/usr/bin/tproxy-manager.sh restart only
/usr/bin/tproxy-manager.sh stop
/usr/bin/tproxy-manager.sh status
/usr/bin/tproxy-manager.sh diag
```

## Команды

Поддерживаются:

```txt
tproxy-manager.sh start [-q] [bypass|only]
tproxy-manager.sh restart [-q] [bypass|only]
tproxy-manager.sh reapply [-q]
tproxy-manager.sh refresh [-q]
tproxy-manager.sh stop
tproxy-manager.sh status
tproxy-manager.sh diag
```

Аргумент `[bypass|only]` переопределяет `port_mode` только для текущего запуска.

`restart` снимает правила и ставит их снова. `reapply` применяет сохранённые настройки без остановки: новые правила заменяют старые одной операцией `nft`. Ту же команду вызывает кнопка `Перезапустить` в LuCI.

После успешного запуска настройки и списки, по которым построены правила, записываются в `/var/run/tproxy-manager.applied`. `refresh`, `status` и `diag` работают с ними, поэтому сохранённые, но не применённые настройки не попадают в правила случайно.

`refresh` применяет правила заново, если изменились адреса LAN, например провайдер выдал новый IPv6-префикс. Режим портов остаётся тем, с которым правила были запущены. Команда также завершает запуск, отложенный из-за отсутствующего интерфейса. Выключенный перехват она не включает. Её вызывает `/etc/hotplug.d/iface/95-tproxy-manager` через 5 секунд после событий `ifup` и `ifupdate`.

`start` предупреждает, если на TCP-порту TPROXY никто не слушает, но правила применяет: при загрузке ядро может стартовать позже.

## UCI-конфигурация

Базовая секция:

```uci
config main 'main'
  option log_enabled '1'
  option nft_table 'tp_mgr'
  option ifaces 'br-lan'
  option ipv6_enabled '1'

  option tproxy_port '61219'
  option fwmark_tcp '0x1'
  option fwmark_udp '0x2'
  option rttab_tcp '100'
  option rttab_udp '101'

  option port_mode 'bypass'
  option ports_file '/etc/tproxy-manager/tproxy-manager.ports'

  option bypass_v4_file '/etc/tproxy-manager/tproxy-manager.v4'
  option bypass_v6_file '/etc/tproxy-manager/tproxy-manager.v6'

  option src_mode 'off'
  option src_only_v4_file '/etc/tproxy-manager/tproxy-manager.src4.only'
  option src_only_v6_file '/etc/tproxy-manager/tproxy-manager.src6.only'
  option src_bypass_v4_file '/etc/tproxy-manager/tproxy-manager.src4.bypass'
  option src_bypass_v6_file '/etc/tproxy-manager/tproxy-manager.src6.bypass'
```

Замечания:

- `tproxy_port` задаёт единый порт, если не используются раздельные TCP/UDP-поля.
- `ifaces` — список LAN-интерфейсов, через которые перехватывается трафик.
- `port_mode`:
  - `bypass` — перечисленные порты исключаются из проксирования;
  - `only` — через прокси идут только перечисленные порты.
- `src_mode`:
  - `off`
  - `only`
  - `bypass`

## GEO datadir

Пакет создаёт каталог `/usr/share/tproxy-manager` для GEO-баз. Дефолтный `/etc/tproxy-manager/geo-sources.conf` скачивает туда:

- `/usr/share/tproxy-manager/geoip.dat`
- `/usr/share/tproxy-manager/geosite.dat`

Proxy daemon должен смотреть в этот каталог. Для Xray через UCI:

```sh
uci set xray.config.datadir='/usr/share/tproxy-manager/'
uci commit xray
/etc/init.d/xray restart
```

## Формат файлов списков

### ports_file

Поддерживаются:

- `80`
- `1000-2000`
- `tcp:443`
- `udp:53`
- `both:123`

Пример:

```txt
80
tcp:443
udp:53
both:123
1000-2000
udp:6000-7000
```

### bypass_v4_file / bypass_v6_file

Поддерживаются IP и CIDR:

```txt
192.168.1.0/24
10.0.0.1
2001:db8::/32
```

### src_only_* / src_bypass_*

Поддерживаются IP и CIDR по тем же правилам.

Комментарии и пустые строки допустимы во всех списках.

## Диагностика

Проверьте:

```sh
/etc/init.d/tproxy-manager status
/etc/init.d/tproxy-manager diag
```

Полезно также смотреть:

```sh
logread | tail -n 200
nft list ruleset
ip rule
ip -6 rule
```

## Привязка к Xray/Mihomo

Сам TPROXY-движок не управляет конфигами `xray` или `mihomo`. Он только перехватывает трафик и перенаправляет его на локальный TPROXY listener.

Поэтому отдельно нужно убедиться, что ваш proxy-engine:

- слушает правильный порт;
- корректно принимает прозрачный трафик;
- запущен до применения правил или перезапущен после них.

## Интеграция с LuCI

Через LuCI-модуль `TPROXY` вы настраиваете те же параметры UCI и файлы списков, но без ручного редактирования `/etc/config/tproxy-manager`.

Если нужен UI-уровень, сценарии `Watchdog`, работа с `XRAY`, `MIHOMO` и GEO-обновлениями, используйте [README.md](../README.md).

## Свои и чужие объекты

Сервис меняет и удаляет только то, что создал сам:

| Объект | Как помечен |
| --- | --- |
| таблица nft | комментарий `TPROXY rules of tproxy-manager` |
| `ip rule` и маршрут | запись в `/var/run/tproxy-manager.owned`, дополнительно `protocol 221` |

```sh
nft list table inet tp_mgr | grep comment
cat /var/run/tproxy-manager.owned
ip rule | grep 'proto 221'
ip route show table all proto 221
```

Каждое правило и маршрут записываются в перечень до добавления, поэтому перечень верен и после сбоя посреди запуска. `protocol 221` ничего не доказывает: этим номером может пользоваться другая программа. Имя таблицы, метка или номер таблицы маршрутизации в настройках тоже ничего не доказывают. Таблицы маршрутизации 0, 253, 254 и 255 не принимаются.

Что происходит с объектом, которого нет в перечне:

| Случай | Поведение |
| --- | --- |
| запуск, проба или сохранение, имя, правило или маршрут заняты | ошибка, прежние правила продолжают работать |
| в таблице маршрутизации уже стоит такой же маршрут (`local default dev lo`) | при откате, после остановки и при работающем перехвате он используется, но не меняется и не удаляется |
| откат, а таблицу маршрутизации занял несовместимый маршрут | он остаётся, прежние правила работают через свободную таблицу с номером от 1000 до следующего запуска, LuCI об этом сообщает |
| откат, а имя таблицы nft занято | таблица остаётся, прежние правила восстанавливаются под другим именем |
| восстановить прежние правила нельзя | состояние `rollback_incomplete` с указанием, что мешает |
| остановка и удаление пакета | остаётся на месте |

Объекты, созданные прежними версиями без пометки, узнаются по файлу состояния и заменяются помеченными при первом запуске, без перерыва в перехвате.

Чего определить нельзя:

- Чужое правило или маршрут без `protocol`, полностью совпадающие с созданными версией до 26.12.28, неотличимы от них и при обновлении заменяются. После первого запуска новой версии такой неоднозначности нет.
- Если и перечень, и файлы состояния пропали или повреждены, ничего, кроме помеченной таблицы nft, не удаляется. `stop` предупреждает об этом. Следующий запуск использует уже стоящие подходящие правила и не создаёт вторых, а перезагрузка убирает всё.

## Проба настроек

Кнопка `Применить с подтверждением` в LuCI включает новые настройки на 90 секунд, см. [README.md](../README.md#проба-с-автоматическим-откатом). Пока идёт проба, `start`, `stop`, `restart` и `reapply` отвечают кодом 3 и ничего не меняют.

| Состояние | Что происходит |
| --- | --- |
| `prepared` | изменения показаны, файлы и правила прежние |
| `applying` | записываются файлы и правила; через 60 секунд попытка прерывается и откатывается |
| `pending` | новые настройки работают, идут 90 секунд |
| `rolling_back` | возвращаются сначала прежние правила, затем файлы, до трёх попыток |
| `rollback_incomplete` | вернуть всё не удалось, копии сохранены |

```sh
/usr/libexec/tproxy-manager/safe-apply status         # состояние и причина последнего отката
/usr/libexec/tproxy-manager/safe-apply confirm <id>   # оставить новые настройки
/usr/libexec/tproxy-manager/safe-apply rollback       # вернуть прежние сейчас или повторить откат
/usr/libexec/tproxy-manager/safe-apply discard        # удалить копии, файлы оставить как есть
```

Решение об откате хранится в `/var/run/tproxy-manager.safe-apply/decided`, поэтому сбой записи во флеш-память его не задерживает. На диске неподтверждённая проба остаётся неподтверждённой: после перезагрузки она отменяется до запуска правил.

Копии лежат в `/etc/tproxy-manager/.safe-apply/txn`: `1.before` — прежний `/etc/config/tproxy-manager`, остальные `N.before` — списки, пути указаны в `manifest`. Если команды недоступны, верните файлы вручную и запустите перехват:

```sh
cp /etc/tproxy-manager/.safe-apply/txn/1.before /etc/config/tproxy-manager
rm -rf /etc/tproxy-manager/.safe-apply/txn
/etc/init.d/tproxy-manager restart
```

## Безопасный откат

```sh
/etc/init.d/tproxy-manager stop
```

Это удаляет правила, маршруты и артефакты, созданные backend-скриптом.
