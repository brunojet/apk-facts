"""apk-facts: extrai FATOS de um APK em JSON usando ferramentas oficiais (sem decisao)."""
__version__ = "1.0.0"  # antes dos imports: envelope.py le daqui (GENERATOR)

from .runner import ALL, DEFAULT, run  # noqa: E402

__all__ = ["ALL", "DEFAULT", "run"]
