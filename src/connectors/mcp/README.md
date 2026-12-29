# MCP-драйверы (`src/connectors/mcp`)

Драйвер [tinvest_driver.py](tinvest_driver.py) проверяет подписанную привязку владельца и читает отдельный файл токена при каждом вызове. [Клиент](client.py) обращается к `https://invest-public-api.tbank.ru/mcp`, согласует версию MCP и проверяет список инструментов. Поддержаны `invest_list_accounts` и `invest_get_portfolio` для открытого счёта из полученного списка. Доступны только `execute` и режим `read` протокола v2. Внешний сервер не получает внутренний конверт `_meta`.

## Контракт взаимодействия

`connector-mcp` ([`service.py`](../service.py), [`drivers.py`](../drivers.py)) обращается к локальному драйверу по Unix-сокету `/app/drivers/<provider_id>.sock` (права `0600`, владелец совпадает с процессом коннектора):

- **Метод и путь:** `POST http://localhost/mcp`, заголовок `Accept-Encoding: identity`.
- **Формат запроса (JSON-RPC 2.0):**
  ```json
  {
    "jsonrpc": "2.0",
    "id": "<operation_id>",
    "method": "tools/call",
    "params": {
      "name": "<tool_id>",
      "arguments": {},
      "_meta": {
        "method": "execute | get_status | cancel",
        "request": {}
      }
    }
  }
  ```
- **Формат ответа:** JSON-RPC 2.0 с тем же `id`, без поля `error`, `result.isError: false` и объектом `result.structuredContent`, соответствующим схеме `WireResult` из `src/common/wire/connector.py`.

Подробное описание публикации подписанных каталогов и подключения провайдеров см. в [docs/architecture/connectors.md](../../../docs/architecture/connectors.md).
