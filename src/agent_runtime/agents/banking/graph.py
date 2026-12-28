"""Ограничивает запросы банковских данных каталогом владельца."""

from ..supervisor.planning import Read, read_graph


def build(read: Read) -> Read:
    """Создаёт подграф чтения банковских данных через проверенный коннектор."""
    return read_graph("bank", read)
