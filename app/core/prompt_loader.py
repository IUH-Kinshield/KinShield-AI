from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
import yaml

from app.core.config import get_settings

PROMPTS_DIR = Path(__file__).resolve().parent.parent.parent / "prompts"


@dataclass(frozen=True)
class PromptSpec:
    name: str
    version: str
    description: str
    system_prompt: str
    user_template: str

    def render_user(self, **kwargs: Any) -> str:
        return self.user_template.format(**kwargs)


@lru_cache(maxsize=32)
def _load_cached(prompt_name: str) -> PromptSpec:
    path = PROMPTS_DIR / f"{prompt_name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Prompt file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return PromptSpec(
        name=str(data.get("name", prompt_name)),
        version=str(data.get("version", "1.0.0")),
        description=str(data.get("description", "")),
        system_prompt=str(data.get("system_prompt", "")).strip(),
        user_template=str(data.get("user_template", "")).strip(),
    )


def load_prompt(prompt_name: str) -> PromptSpec:
    if get_settings().prompt_reload:
        _load_cached.cache_clear()
    return _load_cached(prompt_name)
