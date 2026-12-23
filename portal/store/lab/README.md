# Стенд магазина

Запуск из корня проекта в отдельном окружении с Docker Compose, Chromium в /usr/bin/chromium, Python с Flask 3.1, psycopg 3, cryptography, argon2-cffi и Playwright. Используйте один постоянный закрытый каталог на проект Compose lastvnshoplab. Не подключайте рабочие базы.

```bash
export LAB_DIR="$HOME/.lastvn-shop-lab" LAB_OUT="$HOME/lastvn-shop-images"
mkdir -p "$LAB_OUT"
bash portal/store/lab/db.sh up
(cd portal && python3 -B -m store.lab.integration)
bash portal/store/lab/db.sh check
bash portal/store/lab/db.sh stop
```

Тест поднимает временный HTTP-сервер на loopback. После теста сервер закрывается. PostgreSQL хранит тестовые записи между запусками в томе Docker. Счётчики накопительные. Для повторного запуска после stop используйте up. Ограничения частоты действуют и на стенде.

Главная и /shop открывают каталог. По прямому пути /vpn доступна информационная копия портала. Отсутствие ссылки в меню не ограничивает доступ к информации. API магазина выдаёт отдельную сессию. Пользователи портала для проверки входа созданы в fixture.db, приложение открывает её только для чтения.

Почта и Telegram имитируются в integration.py. В реальном адаптере start_link и callback должны получать только проверенные обновления бота. Бот стенда вымышленный. Оплата отключена, заказ создаёт запись в shop_plans в ожидании активации. Эта схема и сервер не входят в развёртывание сайта.
