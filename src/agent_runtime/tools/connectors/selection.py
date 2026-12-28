"""Отбирает инструменты из проверенного каталога без отправки запросов или выдачи полномочий."""

from collections.abc import Mapping

from src.common.wire.connector import ExternalTool, ExternalToolV2


def select_delegated_write(
    catalog: Mapping[str, ExternalTool], owner: str, target: ExternalTool,
) -> ExternalToolV2 | None:
    """Проверяет точную привязку записи к владельцу и снимку без переключения провайдера."""
    tool = catalog.get(target.tool_id)
    if (
        isinstance(tool, ExternalToolV2) and tool == target and tool.enabled and owner in tool.owners
        and tool.effect == "write" and tool.supports_status and tool.delegated_write
    ):
        return tool
    return None


def read_candidates(
    catalog: Mapping[str, ExternalTool], owner: str, target: ExternalTool, alternatives: tuple[ExternalTool, ...],
) -> tuple[ExternalTool, ...]:
    """Сохраняет порядок явно разрешённых источников с одинаковым контрактом чтения.

    Совпадение схем само по себе не разрешает замену источника. Доверенный вызывающий код
    передаёт точные описания допустимых альтернатив, включая провайдера, подключение и снимок.
    """
    if target.effect != "read" or not target.enabled or owner not in target.owners:
        return ()
    selected: dict[str, ExternalTool] = {}
    for candidate in (target, *alternatives):
        tool = catalog.get(candidate.tool_id)
        if (
            tool is not None and tool == candidate and tool.enabled and owner in tool.owners
            and tool.effect == "read" and tool.domain == target.domain and tool.version == target.version
            and tool.knowledge_action == target.knowledge_action and tool.input_schema == target.input_schema
            and tool.output_schema == target.output_schema
        ):
            selected[tool.tool_id] = tool
    return tuple(selected.values())
