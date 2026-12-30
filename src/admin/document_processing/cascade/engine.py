"""Запускает локальный llama-mtmd-cli для DeepSeek-OCR-2 и Qwen."""

from contextlib import suppress
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile

from ..correction.models import ModelSpec

_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)
_CGROUP_V2_CPU = Path("/sys/fs/cgroup/cpu.max")
_CGROUP_V1_CPU_QUOTA = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
_CGROUP_V1_CPU_PERIOD = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
_CGROUP_V2_MEMORY = Path("/sys/fs/cgroup/memory.max")
_CGROUP_V1_MEMORY = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
_CONSTRAINED_MEMORY_BYTES = 10 * 1024**3
_UNLIMITED_CGROUP_V1_MEMORY = 1 << 60
_MAX_AUTO_THREADS = 8
_MAX_OVERRIDE_THREADS = 32
_IMAGE_TOKENS = 4096
_TEMPLATE_RESERVE = 512
_SYSTEM = (
    "Ты восстанавливаешь текст одной страницы документа. "
    "Верни только текст этой страницы без пояснений, комментариев и перевода. "
    "Сохрани структуру страницы. Используй Markdown только для структуры: таблицы (| ... |), заголовки (#) и списки. "
    "Не оборачивай ответ в блок кода (```). Не используй HTML-теги, жирный шрифт (**...**) или курсив (*...*). "
    "Не добавляй сведений, которых нет на странице, и не строй домыслов. "
    "Если переданы предыдущие распознавания, используй их только как подсказку и сверь с изображением."
)


def cli_path(models: Path) -> Path:
    """Находит llama-mtmd-cli в поставке обработчика, рядом с весами или в PATH."""
    override = os.environ.get("FAA_LLAMA_MTMD")
    if override:
        path = Path(override)
        if path.is_file():
            return path
    names = ("llama-mtmd-cli.exe", "llama-mtmd-cli")
    roots = [
        models / "llama",
        models,
        models.parent / "llama",
        Path(sys.executable).resolve().parent / "llama",
        Path(sys.executable).resolve().parent.parent / "llama",
        Path(__file__).resolve().parents[1] / "llama",
    ]
    for folder in roots:
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return candidate
    found = shutil.which("llama-mtmd-cli") or shutil.which("llama-mtmd-cli.exe")
    if found:
        return Path(found)
    raise FileNotFoundError("Не найден llama-mtmd-cli")


def _read_cgroup_text(path: Path) -> str | None:
    """Читает текстовый файл cgroup или возвращает None при отсутствии и ошибке чтения."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _cgroup_cpu_quota() -> float | None:
    """Возвращает квоту CPU контейнера из cgroup v2 или cgroup v1 на Linux."""
    if sys.platform != "linux":
        return None
    v2 = _read_cgroup_text(_CGROUP_V2_CPU)
    if v2 is not None:
        parts = v2.split()
        if len(parts) >= 2 and parts[0] != "max":
            try:
                quota = int(parts[0])
                period = int(parts[1])
            except ValueError:
                return None
            if quota > 0 and period > 0:
                return quota / period
        return None
    raw_quota = _read_cgroup_text(_CGROUP_V1_CPU_QUOTA)
    raw_period = _read_cgroup_text(_CGROUP_V1_CPU_PERIOD)
    if raw_quota is None or raw_period is None:
        return None
    try:
        quota = int(raw_quota.strip())
        period = int(raw_period.strip())
    except ValueError:
        return None
    if quota > 0 and period > 0:
        return quota / period
    return None


def _resolve_threads() -> int:
    """Вычисляет число потоков llama-mtmd-cli с учётом переменной среды, affinity и квоты CPU."""
    override = os.environ.get("FAA_LLAMA_THREADS")
    if override is not None:
        try:
            parsed = int(override.strip())
        except ValueError:
            parsed = 0
        if parsed > 0:
            return min(_MAX_OVERRIDE_THREADS, parsed)
    candidates: list[float] = [float(os.cpu_count() or 1)]
    if hasattr(os, "sched_getaffinity"):
        with suppress(OSError):
            affinity = len(os.sched_getaffinity(0))
            if affinity > 0:
                candidates.append(float(affinity))
    quota = _cgroup_cpu_quota()
    if quota is not None and quota > 0:
        candidates.append(quota)
    return max(1, min(_MAX_AUTO_THREADS, int(min(candidates))))


def _memory_limit_bytes() -> int | None:
    """Возвращает жёсткий лимит памяти cgroup в байтах на Linux или None, если лимит не задан."""
    if sys.platform != "linux":
        return None
    v2 = _read_cgroup_text(_CGROUP_V2_MEMORY)
    if v2 is not None:
        text = v2.strip()
        if text == "max":
            return None
        try:
            value = int(text)
        except ValueError:
            return None
        return value if value > 0 else None
    v1 = _read_cgroup_text(_CGROUP_V1_MEMORY)
    if v1 is None:
        return None
    try:
        value = int(v1.strip())
    except ValueError:
        return None
    return value if 0 < value < _UNLIMITED_CGROUP_V1_MEMORY else None


def _is_memory_constrained() -> bool:
    """Определяет, работает ли процесс в контейнере с жёстким лимитом памяти не выше 10 GiB."""
    limit = _memory_limit_bytes()
    return limit is not None and limit <= _CONSTRAINED_MEMORY_BYTES


def _context_size(*, constrained: bool, deepseek: bool, thinking: bool) -> int:
    """Выбирает явный размер контекста для режима памяти, модели и рассуждения."""
    if deepseek:
        return 4096 if constrained else 8192
    if constrained:
        return 14336 if thinking else 12288
    return 20480 if thinking else 16384


def _generation_limit(thinking: bool) -> int:
    """Возвращает число токенов ответа с учётом режима рассуждения."""
    return 4096 if thinking else 2048


def _bounded_hints(paddle: str, deepseek: str, budget: int) -> tuple[str, str]:
    """Делит бюджет байтов UTF-8 поровну и отдаёт остаток более длинной подсказке."""
    first = (paddle or "—")[:budget].encode("utf-8")
    second = (deepseek or "—")[:budget].encode("utf-8")
    first_limit = max(budget // 2, budget - len(second))
    first = first[:first_limit]
    second = second[:budget - len(first)]
    # Отбрасывает только неполный символ на границе среза.
    return first.decode("utf-8", errors="ignore"), second.decode("utf-8", errors="ignore")


def _clean(text: str) -> str:
    """Удаляет служебный вывод CLI, рассуждения и обрамление всей страницы блоком кода."""
    text = _THINK.sub("", text)
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("llama_", "clip_", "mtmd", "main:", "load_", "print_info", "system_info")):
            continue
        lines.append(line.rstrip())
    page = "\n".join(lines).strip()
    rows = page.split("\n")
    if (
        len(rows) >= 2
        and rows[0].lower() in {"```", "```markdown", "```text"}
        and rows[-1].strip() == "```"
        and not any(row.strip() == "```" for row in rows[1:-1])
    ):
        return "\n".join(rows[1:-1]).strip("\n")
    return page


def complete(
    models: Path,
    weights: Path,
    prompt: str,
    *,
    image: Path | None = None,
    mmproj: Path | None = None,
    thinking: bool = False,
    deepseek: bool = False,
    constrained: bool | None = None,
    timeout: float = 600,
) -> str:
    """Возвращает детерминированный текст модели при нулевой температуре.

    Аргументы:
        models: Каталог весов каскада.
        weights: Файл GGUF выбранной модели.
        prompt: Текст запроса страницы.
        image: Растр страницы для зрительной модели.
        mmproj: Проектор зрительной модели.
        thinking: Включает расширенный лимит токенов для режима рассуждения.
        deepseek: Добавляет параметры шаблона DeepSeek-OCR-2.
        constrained: Фиксирует режим памяти, выбранный при расчёте бюджета запроса.
        timeout: Предел ожидания CLI в секундах.

    Возвращает:
        Очищенный текст страницы в UTF-8.

    Вызывает:
        ValueError: Если CLI завершился с ошибкой или вернул пустой текст.
        FileNotFoundError: Если llama-mtmd-cli недоступен.

    Побочные эффекты:
        Запускает llama-mtmd-cli и читает только stdout. Журнал CLI остаётся в stderr.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", prefix="prompt-", suffix=".txt", delete=False
    ) as prompt_file:
        prompt_path = Path(prompt_file.name)
        with suppress(OSError):
            os.chmod(prompt_path, 0o600)
        prompt_file.write(prompt)
    try:
        if constrained is None:
            constrained = _is_memory_constrained()
        command = [
            str(cli_path(models)),
            "-m",
            str(weights),
            "-f",
            str(prompt_path),
            "--temp",
            "0",
            "-n",
            str(_generation_limit(thinking)),
            "-c",
            str(_context_size(constrained=constrained, deepseek=deepseek, thinking=thinking)),
            "--no-warmup",
            "-t",
            str(_resolve_threads()),
        ]
        if constrained or not deepseek:
            command.extend(["-b", "512", "-ub", "256"])
        if not deepseek:
            command.extend(["-fa", "on", "-ctk", "q8_0", "-ctv", "q8_0"])
            if image is not None:
                command.extend(["--image-max-tokens", str(_IMAGE_TOKENS)])
        if image is not None:
            command.extend(["--image", str(image)])
        if mmproj is not None:
            command.extend(["--mmproj", str(mmproj)])
        if deepseek:
            command.extend(
                [
                    "--chat-template",
                    "deepseek-ocr",
                    "--no-jinja",
                    "--flash-attn",
                    "off",
                    "--dry-multiplier",
                    "0.8",
                    "--dry-base",
                    "1.75",
                    "--dry-allowed-length",
                    "2",
                    "--dry-penalty-last-n",
                    "64",
                    "--dry-sequence-breaker",
                    "none",
                ]
            )
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
        )
    finally:
        with suppress(OSError):
            prompt_path.unlink(missing_ok=True)
    if result.returncode != 0:
        raise ValueError("Модель не завершила распознавание страницы")
    text = _clean(result.stdout)
    if not text:
        raise ValueError("Модель вернула пустой текст страницы")
    return text


def deepseek_page(models: Path, image: Path, timeout: float = 600) -> str:
    """Распознаёт страницу через DeepSeek-OCR-2."""
    return complete(
        models,
        models / "deepseek.gguf",
        "Free OCR.",
        image=image,
        mmproj=models / "deepseek.mmproj.gguf",
        deepseek=True,
        timeout=timeout,
    )


def qwen_page(
    models: Path,
    image: Path | None,
    paddle: str,
    deepseek: str,
    spec: ModelSpec,
    timeout: float = 600,
) -> str:
    """Собирает текст страницы, резервируя контекст под изображение, шаблон и ответ Qwen."""
    constrained = _is_memory_constrained()
    context = _context_size(constrained=constrained, deepseek=False, thinking=spec.thinking)
    mode = "/think" if spec.thinking else "/no_think"
    template = f"{_SYSTEM}\n{mode}\nТекст PaddleOCR:\n{{}}\n\nТекст DeepSeek-OCR-2:\n{{}}\n"
    # Для байтового BPE число байтов UTF-8 ограничивает число токенов сверху.
    budget = context - _generation_limit(spec.thinking) - _TEMPLATE_RESERVE
    if image is not None:
        budget -= _IMAGE_TOKENS
    budget -= len(template.format("", "").encode("utf-8"))
    prompt = template.format(*_bounded_hints(paddle, deepseek, budget))
    return complete(
        models,
        models / "qwen.gguf",
        prompt,
        image=image,
        mmproj=models / "qwen.mmproj.gguf",
        thinking=spec.thinking,
        constrained=constrained,
        timeout=timeout,
    )
