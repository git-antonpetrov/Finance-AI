# Сети и локальные каналы

[Compose](../../docker-compose.yml) создаёт изолированные мостовые сети. Только `caddy-app` публикует на хосте порты 80 и 443; `caddy-rag` работает исключительно во внутренних сетях без публикации портов. Другие сервисы используют имена Docker DNS и приватные тома.

| Сеть | Участники | Назначение |
| --- | --- | --- |
| `edge_net` (10.90.10.0/24) | caddy-app | Публичный вход администратора, `USER_DOMAIN` и `ENROLL_DOMAIN` на 10.90.10.10 |
| `admin_net` (10.90.20.0/24, internal) | caddy-app, app-server | Внутренний прокси-канал `caddy-app` (10.90.20.10) → `app-server` и доступ административного контура |
| `user_net` (internal) | caddy-app, user-edge | HTTP `caddy-app` → `user-edge:8080` с секретом `PROXY_USER_SECRET` или `PROXY_ENROLL_SECRET`. `user-edge` работает в профиле `user` |
| `user_delivery_net` | user-delivery | Исходящий HTTPS `user-delivery` к фиксированным API Cloudflare Email Sending и SMS.RU. Сеть не `internal` и не публикует порты |
| `agent_runtime_net` (10.90.40.0/24, internal) | caddy-rag, agent-runtime, vertex-egress | Отчёты и заявки через 10.90.40.10 (`admin-server.internal`, `rag-api.internal`) и выход к Google через 10.90.40.20 |
| `connectors_net` (10.90.60.0/24, internal) | caddy-rag, rag-connector | Поиск и чтение корпуса через mTLS на 10.90.60.10 |
| `rag_api_net` (10.90.70.0/24, internal) | caddy-rag, rag-api | Изолированный канал `caddy-rag` (10.90.70.10) → `rag-api:8000` |
| `tinvest_mcp_net` | tinvest-mcp-driver | HTTPS к фиксированному MCP-адресу Т-Инвестиций |
| `tbank_web_net`, `sber_web_net`, `alfa_web_net`, `vtb_web_net` | По одному банковскому драйверу в каждой сети | Исходящие запросы Chromium, проверка источника в драйвере |
| `tavily_net` | tavily-driver | HTTPS к Tavily в дополнительном профиле `web` |
| `vertex_net` | vertex-egress, rag-api, vector-worker | [Передача TLS по SNI](../architecture/gramine.md) для ядра и прямой выход к Vertex AI для поиска и индексации |
| `runtime_pg_net` (internal, 10.90.50.0/24) | agent-runtime, postgres-db | TLS к runtime_db от роли runtime_app |
| `user_pg_net` (internal, 10.90.80.0/24) | user-server, postgres-db | TLS к user_db от роли user_app. `user-server` работает в профиле `user` |
| `data_net` (internal) | app-server, rag-api, document-worker, document-storage-init, vector-worker, postgres-db, redis, minio, chromadb, опционально pgadmin | [Хранилища](../architecture/storage.md) без опубликованных портов |
| `pki_net` (internal) | root-ca | Однократный выпуск в выделенные тома |

У `app-server` только две внутренние сети. Он принимает запросы через `admin_net` и обращается к хранилищам через `data_net`. Прямого выхода в `vertex_net` у него нет.

Профиль `user` поднимает `user-signer`, `user-delivery`, `user-server` и `user-edge`. У `user-signer` задано `network_mode: none`, поэтому IP-сетей у него нет.

## Как читать нативную карту Docker

Экран «Сети и связи» строит одну карту по снимку [мониторинга](../deploy/monitoring.md).
Снимок даёт состав сетей, адресные диапазоны, признак `internal`, контейнеры и их состояния.
Контейнер с несколькими сетями показывается в каждой из них. Узел с плашкой Docker не
означает, что его сервис доступен: для этого учитываются состояние и результат healthcheck.
Контейнеры без IP-интерфейсов проекта вынесены в отдельную группу. Не запущенные в текущем
снимке контейнеры не участвуют в стрелках. В зоне `pki_net` однократный выпускатель `root-ca` остаётся виден после завершения, даже если Docker уже отсоединил его от сети. Эта карточка не означает активный сетевой интерфейс.

- **Сплошная зелёная стрелка**: в снимке замечен TCP, который соответствует записи каталога.
- **Пунктирная стрелка**: канал указан в документации, но не наблюдался в этом срезе. Для Unix-сокетов это единственный доступный режим.
- **Сплошная красная стрелка**: TCP замечен, но отсутствует соответствующее описание в каталоге. Это повод сверить конфигурацию, а не доказательство нарушения.

[Исходный каталог стрелок](docker-links.json) входит в образ app-server, а не в установщик.
Клиент получает актуальную версию в поле `network_catalog` авторизованного ответа `GET /api/monitoring`.
На VPS файл `/opt/finance-ai/.monitoring/network-links.json` перекрывает исходный каталог.
Публикуй новую версию заменой файла в том же каталоге, от root с группой 10001 и правами 0640;
перезапуск сервера и переустановка клиента не нужны. В справочнике не хранят секреты.
Если версия повреждена, мониторинг отдаёт `network_catalog: null`; карта остаётся рабочей без справочных стрелок.
Для TCP каталог задаёт инициатора и получателя
по именам сервисов Compose, точную сеть и порт получателя; для Unix-сокетов порт и сеть не заданы.
Протокол и способ защиты в подписи берутся из каталога, а не определяются по TCP-порту.
Сверяй каталог при изменении маршрутов, портов или способов защиты в Compose и конфигурации сервисов.
Карта не дорисовывает связи только из-за общей подсети или `depends_on`; реальные проверки TLS и сертификатов остаются в разделе «Проверки».
Документированные границы отмечены отдельно: внешний клиент → Caddy в `edge_net` и
выход из `vertex_net` в Google OAuth / Vertex AI через `vertex-egress` для ядра и напрямую для сервисов поиска и индексации. Эти стрелки не являются замером внешнего TCP.
Тонкий пунктир без наконечника соединяет интерфейсы одного контейнера и не означает передачу данных.
Если снимок подтверждает `gramine-direct`, карточки ядра помечаются отдельно. `agent_runtime_net` и
`runtime_pg_net` — сети контейнера ядра, а не граница анклава; Docker-соседи не считаются частью анклава.
Тома и TCP без определённой пары интерфейсов на карте не показаны.
Соединения профиля `user` (`caddy-app` → `user-edge` и `user-server` → `postgres-db`) входят в каталог. При выключенном
профиле его контейнеров нет в снимке, и эти стрелки не показываются. `user-signer` на карте остаётся без IP-интерфейсов. `user-delivery` виден в `user_delivery_net`.

## HTTP и TLS

[Правила публичного Caddy](../../src/infra/caddy/Caddyfile.app) (`caddy-app`) и [внутреннего шлюза RAG](../../src/infra/caddy/Caddyfile.rag) (`caddy-rag`) требуют клиентские сертификаты на защищённых входах и заменяют входящие служебные заголовки. Все публичные сайты `caddy-app` слушают только `10.90.10.10`. Caddy сверяет `Host` с SNI и при несовпадении обрывает соединение. `caddy-app` передаёт запросы админки в `app-server:8000` по `admin_net` с секретом `PROXY_APP_SECRET`.

При `USER_API_ENABLED=true` открываются отдельные сайты. `USER_DOMAIN` требует TLS 1.3 и `require_and_verify` с доверием к корневому сертификату платформы и к открытому `user-ca`. На этот вход допускается только `/user/v1/*` с `OU=user_device`; Caddy передаёт запрос в `user-edge` с `PROXY_USER_SECRET`. `ENROLL_DOMAIN` принимает серверный TLS без клиентского сертификата и передаёт в `user-edge` только `POST /enroll/v1/start`, `/enroll/v1/verify`, `/enroll/v1/complete`, `/enroll/v1/recover` с `PROXY_ENROLL_SECRET`, а также точные `GET /.well-known/assetlinks.json` и `GET /.well-known/apple-app-site-association`. На `ADMIN_DOMAIN` и `ADMIN_LOCAL_DOMAIN` путь `/user/v1/*` сохраняется для прежних пользовательских сертификатов платформы. `user-ca` в доверие административного входа не входит. При `USER_API_ENABLED=false` сайты `USER_DOMAIN` и `ENROLL_DOMAIN` не создаются, а `/user/v1/*` на административном имени возвращает 404. На остальные маршруты устройства пользователей не допускаются.

Несовпавший трафик на `10.90.10.10:443` и `10.90.10.10:80` Caddy обрывает директивой `abort`, без запасного сайта и без пустого ответа 200. Закрытый шлюз `caddy-rag` обслуживает имена `admin-server.internal` и `rag-api.internal` на адресах сетей рантайма (`10.90.40.10`) и коннекторов (`10.90.60.10`) и проксирует их в `rag-api:8000` по `rag_api_net` с секретом `PROXY_RAG_SECRET`. Для RAG дополнительно действуют отпечаток клиентского сертификата, nonce и подпись сообщения. Системные маршруты `/api/v1/rag/*` присутствуют только в `rag-api` и физически недоступны через `caddy-app`. Локальная проверка `/health` выполняется внутри каждого контейнера.

PostgreSQL проверяет роль и целевую БД при TLS-соединении. Клиенты проверяют имя сервера и CA. Redis принимает только TLS, MinIO использует HTTPS. ChromaDB использует внутренний HTTP с токеном и прикладным шифрованием содержимого чанков. Сетевой доступ к `data_net` сам по себе не предоставляет учётные данные. Хост и администратор Docker входят в доверенную среду. Обычная bridge-сеть не ограничивает исходящий трафик списком разрешённых доменов.

Контейнер ядра имеет только внутренние сети. Внутри контейнера мост передаёт трафик по loopback на портах 17000–17006. Внутренний шлюз принимает TLS на 10.90.40.20:443 без публикации на хост.

## Unix-сокеты

Стрелка идёт от клиента, который монтирует том только для чтения, к сервису, который создаёт сокет. В каталоге у этих каналов `network` и `port` равны `null`. Сборщик TCP их не измеряет. Для пары `agent-runtime` → `user-server` одна стрелка объединяет выдачу и проверку. Обратная стрелка показывает вызов подписанного API.

Ядро вызывает шлюзы `connector-api`, `connector-browser`, `connector-mcp` и `connector-sandbox` через отдельные сокеты. Все четыре шлюза обращаются к `user-server` за проверкой. Шлюз MCP вызывает `tinvest-mcp-driver` через `connector_mcp_drivers`, а шлюз песочницы вызывает `digital-demo-driver` через `connector_sandbox_drivers`.

[Мониторинг](../deploy/monitoring.md) не добавляет сетевых каналов и не монтирует сокет Docker в контейнеры. Хост публикует снимок через отдельный каталог, доступный только для чтения из app-server.

- Подписанный [API рантайма](../architecture/runtime-api.md) слушает `/app/run/runtime.sock`. Том `agent_runtime_socket` доступен только для чтения `user-server` и не выдаётся коннекторам.
- [Пользовательский сервер](../architecture/user-server.md#каналы-unix-сокетов) не слушает TCP. Compose монтирует `user-server` тома `user_mobile_socket` (`mobile.sock`) и `user_enroll_socket` (`enroll.sock`) на запись, а `user-edge` — только для чтения. Ядро обращается через `user_issue_socket` и `user_check_socket`. Коннекторы получают только `user_check_socket`. Каждый том доступен потребителям только для чтения.
- `user-signer` работает с `network_mode: none` и слушает `signer.sock` в томе `user_signer_socket`. Compose монтирует этот том в `user-server` только для чтения. Закрытый ключ `user-ca` остаётся в `user_signer_data`. Открытый сертификат публикуется в `user_ca_public`.
- `user-delivery` слушает `delivery.sock` в томе `user_delivery_socket` и не принимает входящий TCP. Compose монтирует этот том в `user-server` только для чтения. Исходящие вызовы провайдеров идут через `user_delivery_net`.
- [Коннекторы](../architecture/connectors.md) работают с `network_mode: none`. Сокет ядра отделён от сокетов драйверов. У каждого банка свой том `<provider_id>_driver_socket` с единственным писателем. `connector-browser` читает четыре тома отдельно. Встроенные банковские драйверы не монтируют общий том внешних провайдеров `connector_browser_drivers`.
- [Профиль seccomp Chromium](../../src/connectors/browser/seccomp.json) основан на [профиле Playwright](https://github.com/microsoft/playwright/blob/ae935a43d9e376e4759548f6b3c6905c7b282333/utils/docker/seccomp_profile.json) с SHA256 `cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849`. Единственное изменение касается правила `chroot`. В нём снято условие `CAP_SYS_CHROOT` для работы Chromium в собственном пользовательском пространстве имён. Сам фильтр разрешает этот вызов без проверки пространства имён. Контейнер запускается с `cap_drop: [ALL]`, `no-new-privileges` и включённой песочницей Chromium. SHA256 локального файла с окончаниями строк LF равен `888d853d34ce54f0f84e7e0f3c9c60ab3b55afd7db9cb4054fddf91f63ac8f8c`.
- Канал `sandbox` использует отдельные тома `connector_sandbox_socket` и `connector_sandbox_drivers`. У `digital-demo-driver` нет IP-сети. У каждого банка свой ключ и отдельный каталог профилей. Токены брокера доступны только `tinvest-mcp-driver`.
- У `rag-connector` и `tavily-driver` отдельные тома сокетов. Только `connector-api` монтирует их для чтения в `/app/rag` и `/app/tavily`.
- `admin-device-renewal` также работает без IP-сети, принимает запросы от app-server через приватный сокет и хранит закрытый ключ отдельно от публичного сертификата.

Подробности см. в [PKI](pki.md) и [порядке обновления](../architecture/storage.md).
