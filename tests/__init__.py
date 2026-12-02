"""Testes do apk-facts. A estrutura espelha src/apk_facts: um arquivo por modulo.

Unitarios: sem SDK (`python -m unittest`, na raiz do projeto). test_samples.py precisa de APK_SAMPLES_DIR
(pasta com APKs) e das ferramentas (ANDROID_HOME com cmdline-tools e build-tools, Java 17+,
llvm-readelf/nm, JPype)."""
