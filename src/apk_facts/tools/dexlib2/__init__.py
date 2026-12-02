"""dexlib2 (smali, Google) usada como biblioteca Java pelo Python (JPype). Nada de regra de negocio aqui.

  engine.py   motor: percorre tabelas e instrucoes das DEX e entrega cada parte a quem implementa Detector
  indexed.py  blocos para detectores "procura na tabela e conta onde aparece" (TableIndexed, SiteCounter)
  jvm.py      liga a JVM com a dexlib2 e abre as DEX de um APK (usar so dentro do processo filho)
  client.py   roda um modulo Python num processo filho com a JVM e le o JSON que ele grava
"""
