# sruthi and vishnu
import sys
from pathlib import Path
from loguru import logger
def setup_logger(
    log_dir: str = "logs",
    log_level: str = "INFO",
    rotation: str = "10 MB",
    retention: str = "7 days",
) -> None:
    logger.remove()
    logger.add(
        sys.stderr,
        level=log_level,
        colorize=True,
        format=(
            "<green>{time:HH:mm:ss}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}</cyan>:<cyan>{line}</cyan> — "
            "<level>{message}</level>"
        ),
    )
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)
    logger.add(
        level=log_level,
        format=(
            "{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | "
            "{name}:{line} — {message}"
        ),
        enqueue=True,
    )
    logger.info(
        f"Logger initialised — level={log_level}, "
        f"log_dir={log_path.resolve()}, "
        f"rotation={rotation}, retention={retention}"
    )
def get_agent_logger(agent_name: str):
    return logger.bind(agent=agent_name)
