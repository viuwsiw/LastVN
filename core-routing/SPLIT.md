# LastVN DE–RU, раздел 3.8

## DE с маршрутизацией только в lastos-limits

Если основной Xray передаёт трафик в lastos-limits, а правило ru-v4 с domain:ru есть только в /etc/lastos-limits-egress.json, используйте отдельный режим из корня проекта от root.

```sh
python3 -IB core-routing/split_policy.py de-domains check &&
python3 -IB core-routing/split_policy.py de-domains apply &&
python3 -IB core-routing/split_policy.py de-domains check
```

Меняется только список имён в правиле ru-v4 шлюза. Снимок хранится в /root/lastvn-de-domains-v1. Перезапуск lastos-limits прервёт соединения через шлюз. Ожидаемый результат последней проверки — ADD 0 и de-domains UNCHANGED. Для отката после успешного применения используйте ту же версию и команду `python3 -IB core-routing/split_policy.py de-domains rollback`. Повторите проверку после пересоздания шлюза генератором лимитов.

## DE с одинаковыми правилами в обоих конфигах

Для действующей схемы split с настроенным выходом ru-v4 и уже применённым web-apply выполните от root из корня проекта на DE через консоль VPS.

```sh
python3 -IB core-routing/split_policy.py de check &&
python3 -IB core-routing/split_policy.py de apply &&
python3 -IB core-routing/split_policy.py de check
```

Итоговая проверка должна вернуть `de UNCHANGED`. При изменении правил перезапускаются lastos-limits и xray. Команда отката из той же версии проекта — `python3 -IB core-routing/split_policy.py de rollback`. Используйте её только после успешного `de apply OK`. При ошибке перезапуска установщик сам пытается восстановить конфигурацию. На RU команды не нужны.

## Полное обновление обоих узлов

Запускайте из одной и той же версии репозитория в VNC с правами root.
Сначала на RU выполните `python3 -IB core-routing/split_policy.py ru check`,
затем на DE выполните `python3 -IB core-routing/split_policy.py de check`.
Если оба узла выдали CHECK_OK или UNCHANGED, повторите команды с apply вместо check в том же порядке.
При ошибке остановитесь. Команда rollback вместо apply восстанавливает локальный снимок только при совпадении текущей версии. Если нужно отменить оба изменения, начните с DE. Каждый узел обновляется независимо.

* RU меняет только /etc/lastvn-ru6/egress.json. Внутренний IPv6 SOCKS остаётся доступен по WireGuard. Для внешнего выхода задан ForceIPv4, прямой выход на IPv6 запрещён. Перезапускается lastvn-ru6-egress.
* DE меняет только /usr/local/etc/xray/config.json и /etc/lastos-limits-egress.json. Сохраняются счётчики в конфигурации, клиенты, DNS, ограничения, интерфейсы и настройки выхода DE. Перезапускаются lastos-limits и xray. Соединения прервутся, несохранённые в БД счётчики процессов могут сброситься.
* Снимки содержат секреты. Хранить на VPS в /root/lastvn-split-v2-de и /root/lastvn-split-v1-ru. Не отправлять в Git или чат. Снимок v1-de сохраняется. Для отката к нему нужна предыдущая версия скрипта после отката v2-de.
* При неизвестных правилах, несовместимом генераторе или отсутствии уже установленного web-apply остановитесь. Установщик не удаляет снимки и не обходит защиту от параллельной записи.

Приоритет DE после учёта пользователя
1. Точные имена портала и выделенный IPv4 для TCP 443/19443 через локальные TLS-входы.
2. Существующие блокировки, явные исключения DE из sites.json и правило WEB_DIRECT.
3. Домены RU из действующей конфигурации и DirectSites из sites.json (кроме local и исключений DE), а также Jitsi через ru-v4. Остальные домены через DE.
4. Для запросов без домена блокировать неопознанный FakeIP, GeoIP RU направлять в RU, остальные публичные IPv4 и глобальные IPv6 в DE, завершать отказом.

Правила `domain:` охватывают домен и его поддомены. Зоны .ru, .su и .рф уже включают сайты ведомств, судов, магазинов и банков. Для других зон добавляйте адреса сервисов в DirectSites. У общих платформ указывайте только поддомен сервиса. Банковские адреса сверяйте с [реестром ЦБ](https://www.cbr.ru/banking_sector/credit/cowebsites/). Удаление строки из DirectSites не удаляет её из действующего списка на сервере.

Проверки на DE используют отдельный локальный Xray для TLS и API на обоих портах. Они не воспроизводят клиентский TUN. Для наблюдения за соединениями на внутреннем 29444 в течение 90 секунд запустите `python3 -IB core-routing/portal_watch.py`.

## Ядро веб-сервиса

Путь для 443 по проекту — 83.141.87.71 → lastvn-front (HAProxy, /etc/lastvn-front/front.cfg) → Nginx 127.0.0.1:29444 с PROXY v2.
19443 обслуживает Nginx напрямую. Статический файл /opt/lastvn-portal/index.html собирает portal/build.py.
POST /account/ идёт через /run/lastvn-portal/http.sock к lastvn-portal.service, /opt/lastvn-portal/portal.py. Статусы формирует portal/health.py.
Для /sub/ используется отдельный /run/lastvn-subscription/http.sock. Старое имя sslip.io оставлено для совместимости ссылок.
