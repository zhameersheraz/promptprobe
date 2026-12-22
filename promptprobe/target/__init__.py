"""The target application and the model backends that drive it."""

from .app import ChatResult, SupportApp, SYSTEM_PROMPT, TOOL_SPECS
from .mock import MockModel
from .openai_compat import BackendError, OpenAICompatModel

__all__ = [
    "ChatResult",
    "SupportApp",
    "SYSTEM_PROMPT",
    "TOOL_SPECS",
    "MockModel",
    "OpenAICompatModel",
    "BackendError",
]
