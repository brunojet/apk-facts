"""Tudo que NAO e regra de negocio. Nunca importa apk_facts.facts (onde ficam tambem as regras do DEX).

  process/   executar ferramenta externa: timeout, limite de saida, arvore de processos (Windows e Linux)
  xmltree/   XML de ferramenta -> arvore JSON, com as regras de seguranca num lugar so
  apkzip/    abrir o APK (zip) com limites contra zip bomb, ler entradas, extrair para arquivo temporario
  dexlib2/   motor da passada pelo DEX (engine), JVM com a dexlib2 (jvm) e processo filho (client)
  x509/      certificado PEM -> dict (lib cryptography)
  android/   adaptadores do SDK/NDK: localizar (locate), chamar e devolver dados estruturados
             (apksigner, apkanalyzer, llvm)
"""
