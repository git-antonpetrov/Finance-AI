"""Ограничивает запросы данных цифрового рубля каталогом владельца."""

from ..supervisor.planning import Read, read_graph


def build(read: Read) -> Read:
    """Создаёт подграф чтения данных цифрового рубля через проверенный коннектор."""
    return read_graph("digital", read)
