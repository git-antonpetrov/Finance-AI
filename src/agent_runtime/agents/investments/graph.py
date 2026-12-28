"""Ограничивает запросы инвестиционных данных каталогом владельца."""

from ..supervisor.planning import Read, read_graph


def build(read: Read) -> Read:
    """Создаёт подграф чтения инвестиционных данных через проверенный коннектор."""
    return read_graph("invest", read)
