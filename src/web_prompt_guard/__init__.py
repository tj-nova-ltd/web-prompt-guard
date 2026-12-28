"""Zero-dependency indirect prompt-injection sanitizer for AI agents."""

from .sanitizer import SanitizeReport, sanitize_text, fetch_and_sanitize

__version__ = "0.1.0"
__all__ = ["SanitizeReport", "sanitize_text", "fetch_and_sanitize", "__version__"]
