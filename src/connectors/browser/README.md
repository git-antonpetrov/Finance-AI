# Браузерные драйверы (`src/connectors/browser`)

Драйвер [bank_driver.py](bank_driver.py) принимает только `execute` в режиме `read` протокола v2. [Правила Chromium](banks.py) фиксируют источник для каждого банка и извлекают остатки с валютой. Селекторы проверены на локальных страницах. Совместимость с действующими кабинетами не подтверждена.

[Управление профилем](profiles.py) выполняется на доверенном Linux-хосте. Ввод данных для входа происходит в окне банка. При запросе повторного входа фоновое чтение прекращается.

## Контракт взаимодействия

`connector-browser` ([`service.py`](../service.py), [`drivers.py`](../drivers.py)) обращается к каждому встроенному банку по Unix-сокету `/app/<provider_id>/<provider_id>.sock` в отдельном томе только для чтения. Внутри драйвера тот же сокет расположен по адресу `/app/drivers/<provider_id>.sock`. На стороне коннектора этот общий путь используется только для внешних провайдеров. Сокет принадлежит UID 10001 и имеет права `0600`.

- **Ограничение origin:** провайдер должен присутствовать в JSON-словаре переменной окружения `CONNECTOR_BROWSER_ORIGINS` (только `https://<host>` без путей, параметров и учётных данных).
- **Метод и путь:** `POST http://localhost/v2/scenario`, заголовок `Accept-Encoding: identity`.
- **Формат запроса:**
  ```json
  {
    "origin": "https://provider.example",
    "scenario": "<tool_id>",
    "method": "execute",
    "request": {}
  }
  ```
- **Формат ответа:** JSON-объект `WireResult` из `src/common/wire/connector.py` с совпадающим `operation_id`.

Подробное описание публикации подписанных каталогов и подключения провайдеров см. в [docs/architecture/connectors.md](../../../docs/architecture/connectors.md).
