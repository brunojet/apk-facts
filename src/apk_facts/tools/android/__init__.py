"""Adaptadores das ferramentas do Android SDK/NDK. Cada modulo sabe chamar uma ferramenta e ler a saida
dela; nenhum decide o que entra num fato.

  locate.py       onde estao as ferramentas (ANDROID_HOME, NDK, JAVA_HOME, PATH) e o comando de cada uma
  apksigner.py    verify(): saida "chave: valor" (formatos ate 35 e 36+) + PEM
  apkanalyzer.py  manifest_print(), dex_packages() + parser das referencias
  llvm.py         readelf() (JSON + NEEDED em texto), nm() (simbolos definidos/importados)
"""
