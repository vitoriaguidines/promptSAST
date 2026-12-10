"""PromptSAST: static analysis for LLM applications."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("promptsast")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0.0.0"
