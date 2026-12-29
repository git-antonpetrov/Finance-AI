"""Содержит общие схемы отчёта ядра для системного RAG API и панели мониторинга."""

from datetime import datetime
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.common.wire.rag import REPORT_SUBGRAPHS

REPORT_KEY = "rag:runtime-report"
REPORT_TTL = 90

_Count = Annotated[int, Field(ge=0, le=2**63 - 1)]


class Totals(BaseModel):
    """Показывает завершённые задания с момента запуска."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    processed: _Count
    errors: _Count
    average_ms: float | None = Field(ge=0)

    @model_validator(mode="after")
    def _validate_totals(self) -> Self:
        """Проверяет согласованность счётчиков ошибок, обработанных заданий и среднего времени."""
        if self.errors > self.processed or bool(self.processed) != (self.average_ms is not None):
            raise ValueError("Несогласованные показатели завершённых заданий")
        return self


class Subgraph(Totals):
    """Принимает показатели одного маршрута ядра."""

    name: str

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        """Ограничивает имя подграфа перечнем ``REPORT_SUBGRAPHS``."""
        if value not in REPORT_SUBGRAPHS:
            raise ValueError("Недопустимое имя подграфа")
        return value


class RuntimeReport(Totals):
    """Принимает только агрегаты текущего процесса без идентификаторов и пользовательских полей."""

    started_at: datetime
    healthy: bool
    authorized_api: bool
    active_dialogs: _Count
    running: _Count
    queued: _Count
    subgraphs: list[Subgraph] = Field(max_length=len(REPORT_SUBGRAPHS))

    @field_validator("subgraphs")
    @classmethod
    def _validate_unique_subgraphs(cls, value: list[Subgraph]) -> list[Subgraph]:
        """Отклоняет повторяющиеся имена подграфов в одном отчёте."""
        names = [item.name for item in value]
        if len(names) != len(set(names)):
            raise ValueError("Повторяющиеся имена подграфов в отчёте")
        return value


class Core(RuntimeReport):
    """Добавляет к отчёту серверное время проверки связи."""

    checked_at: datetime
