"""O APK como arquivo zip, lido com seguranca (entrada hostil).

  reader.py   open_apk(path): limites contra zip bomb (abortam), entradas com head/digest/extracted;
              sha256_file(path)
  validate.py apk_problems(path): conferencia rapida antes das ferramentas (existe, zip, limites, manifest)
"""
from .reader import (
                     MAX_ENTRIES,
                     MAX_ENTRY_RATIO,
                     MAX_UNCOMPRESSED,
                     RATIO_MIN_SIZE,
                     ApkZip,
                     Entry,
                     ZipLimitError,
                     check_limits,
                     open_apk,
                     sha256_file,
)
from .validate import apk_problems

__all__ = ["MAX_ENTRIES", "MAX_ENTRY_RATIO", "MAX_UNCOMPRESSED", "RATIO_MIN_SIZE", "ApkZip", "Entry",
           "ZipLimitError", "apk_problems", "check_limits", "open_apk", "sha256_file"]
