"""DevSecOps multi-agent pull request reviewer (GitHub App)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("prreview")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"
