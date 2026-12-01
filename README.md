# apk-facts 1.0

Extrai **fatos** de um APK em JSON, um arquivo por fato, **sem decisão**. As decisões ficam nos gates.
O projeto é Python: ele só chama ferramentas oficiais (ou a melhor disponível) e grava o que elas
entregam. Não há código Java nem leitor de formato binário escrito à mão.

## Ferramentas

| Ferramenta | Origem | Fato | Como é usada |
|---|---|---|---|
| `apkanalyzer` | SDK cmdline-tools | `manifest` | `manifest print` → XML → JSON (`xml.etree`) |
| `apksigner` | SDK build-tools | `signature` | `verify -v --print-certs` (+ `--print-certs-pem` se a versão tiver) |
| `dexlib2` | smali 3.x (Google), vem no cmdline-tools | `calls`, `classes`, `byte_arrays`, `strings` | API chamada do Python via **JPype**, num processo filho |
| `llvm-readelf` / `llvm-nm` | NDK | `native_libs` | `--elf-output-style=JSON`; `nm -D --format=posix` |
| `zipfile` / `hashlib` | Python stdlib | `files` | lista, tamanhos, sha256, magic |
| `apkanalyzer` | SDK cmdline-tools | `crosscheck` (opcional) | `dex packages` comparado com `calls` |

## Fatos

| Fato | Conteúdo | O que **não** prova (campo `limits`) |
|---|---|---|
| `files` | cada entrada do APK: nome, tamanhos, compressão, sha256, 4 primeiros bytes (magic) | — |
| `signature` | verifica?, esquemas v1/v2/v3/v3.1/v4, signatários, digests e chave; saída bruta | — |
| `manifest` | árvore completa + leituras diretas (pacote, SDKs, permissões, componentes) | atributo ausente = `null`; nenhum padrão do Android é deduzido |
| `calls` | chamadas **diretas** a APIs-alvo: quem chama, API chamada, nº de ocorrências | ausência não prova ausência (reflexão, código carregado em execução, nativo) |
| `classes` | classes do APK: superclasse, interfaces, flags | classes do Android/Java não estão na tabela |
| `byte_arrays` | arrays de bytes que, lidos como texto, contêm `http://`/`https://` (+ hex) | bytes cifrados não aparecem |
| `strings` | strings constantes **iguais** ao nome de uma classe-alvo (`a.b.C`, `a/b/C` ou `La/b/C;`), com quem as usa | nome cifrado ou montado por partes não aparece |
| `native_libs` | cada ELF: cabeçalho, NEEDED, build-id (readelf JSON), exports JNI, imports | export JNI ausente não prova nada (`RegisterNatives`) |
| `crosscheck` | referências do apkanalyzer × chamadas da dexlib2 e as divergências | comparação por classe + nome, nível APK |

### Alvos (`data/targets.json`)
Critério: só o que permite **carregar ou executar código remoto**, mais WebView e os grupos de SDK
(prefixos) que a configuração local preencher. Reflexão, cripto, sockets e afins **não** são extraídos (sozinhos não diferenciam
malware de app legítimo).

| Grupo | O quê |
|---|---|
| `dynamic_code_loading` | `DexClassLoader`, `InMemoryDexClassLoader`, `PathClassLoader`, `DelegateLastClassLoader`, `BaseDexClassLoader`, `DexFile` |
| `native_loading_by_path` | `System.load`, `Runtime.load` (`.so` de qualquer caminho; `loadLibrary` não entra) |
| `package_install` | `PackageInstaller.createSession` |
| `shell_exec` | `Runtime.exec`, `ProcessBuilder` |
| `webview` | `WebSettings`/`WebView` (JavaScript, ponte, arquivo, depuração, `loadUrl`) e `SslErrorHandler.proceed` |
| `ota_update_sdk` | prefixos de pacote de atualização remota de código (CodePush, Expo Updates) |
| `pos_api`, `payment_sdk`, `other_acquirer_sdk` | **vazios** no projeto: preencha os prefixos numa cópia do arquivo e use `--config` |

Os fatos `calls`, `classes`, `byte_arrays` e `strings` registram em `observed_targets` a configuração
usada (alvos e sha256 do arquivo), para o consumidor conferir que o que ele exige foi de fato observado.

### `calls`: como uma chamada casa com um alvo
- `class`: a classe e o método são iguais ao alvo (ex.: `dalvik.system.DexClassLoader.<init>`).
- `class_prefix`: a classe chamada começa com um prefixo-alvo (ex.: `com.exemplo.sdk.`).
- `subclass_of_target`: uma classe do APK, cuja cadeia de superclasses (consultada na tabela do
  próprio APK) chega à classe-alvo, chamada com o mesmo nome de método. A cadeia vai junto como
  evidência, ex.: `com.exemplo.MinhaWebView → android.webkit.WebView`.

### Sem hash de método
Não há hash do código dos métodos. Medido nas amostras: o mesmo método de biblioteca (gson, androidx,
support) tem código diferente em cada app (o R8 do app renomeia e otimiza; versões mudam), então o hash
não é estável e não serve como fato. A verificação por hash fica reservada a SDKs verificáveis contra o
artefato oficial do fornecedor.

### Texto com caractere inválido
Strings do DEX podem ter surrogates soltos (comum em ofuscação). Nesses casos o caractere inválido vira
`?` e a contagem fica em `lossy_text_count`.

## Envelope de todo JSON

`schema`, `section`, `apk.sha256`, `generated_at`, `seconds`, `tools` (nome, versão, tempo e
**pico de memória** de cada execução), `limits`, `ok`, `error` e `data`. Qualquer erro, inclusive
estouro de heap da JVM, vira `ok=false` com `data=null`, e o gate trata como ERRO.

## Uso

```
pip install -e .                    # dependência: JPype1
apk-facts doctor                    # ferramentas encontradas e versões
apk-facts run app.apk --out-dir fatos/                 # todos os fatos (sem crosscheck)
apk-facts run app.apk --out-dir fatos/ --crosscheck    # + contraprova
apk-facts calls app.apk --out calls.json               # um fato
apk-facts-calls app.apk                                # idem, executável dedicado
apk-facts crosscheck app.apk --facts-dir fatos/
```
Todos os comandos têm `--help`. Saída: 0 = ok; 4 = algum fato com erro; 3 = erro de uso.

Em Python: `from apk_facts import run; docs = run("app.apk", ["calls", "signature"], out_dir="fatos/")`.

## Variáveis de ambiente

| Variável | Uso |
|---|---|
| `ANDROID_HOME` (ou `ANDROID_SDK_ROOT`) | SDK |
| `ANDROID_BUILD_TOOLS_VERSION` | versão do build-tools (apksigner; o apkanalyzer usa o aapt2 dele). Padrão: a maior |
| `ANDROID_CMDLINE_TOOLS_VERSION` | versão do cmdline-tools (apkanalyzer, dexlib2, baksmali). Padrão: `latest` ou a maior |
| `ANDROID_NDK_HOME` (ou `ANDROID_NDK_ROOT`) | NDK (llvm-readelf/llvm-nm). Padrão: `ANDROID_HOME/ndk/<maior>`, depois o PATH |
| `JAVA_HOME` | Java **17+** (exigido pelo apkanalyzer do cmdline-tools 23) |
| `APK_FACTS_JVM_XMX` | heap de toda JVM (padrão `512m`) |
| `APK_FACTS_DEXLIB2_CLASSPATH` | opcional: jars da dexlib2/baksmali/guava (padrão: os do cmdline-tools) |
| `APK_FACTS_TIMEOUT`, `APK_FACTS_MAX_OUTPUT_MB` | limites por execução de ferramenta (300 s, 256 MB) |
| `APK_FACTS_APKSIGNER`, `APK_FACTS_LLVM_READELF`, `APK_FACTS_LLVM_NM`, `APK_FACTS_JAVA` | overrides |

## Memória e execução

As ferramentas rodam em sequência: files → signature → manifest → dexlib2 → native_libs
(→ crosscheck). No máximo **uma JVM viva por vez**. A JVM da dexlib2 roda num processo Python
filho, que termina ao fim da etapa, com `-Xmx` e `-XX:+ExitOnOutOfMemoryError`.

Medido nas 3 amostras (40–71 MB), com Java 21:

| Etapa | Tempo | Pico |
|---|---|---|
| apksigner | 0,4–1,6 s | 75–225 MB |
| apkanalyzer manifest | ~1 s | ~95 MB |
| dexlib2 (calls+classes+byte_arrays+strings) | 12–16 s | 213–271 MB |
| llvm-readelf/nm (todas as `.so`) | 1,6–7 s | ~50–60 MB |
| apkanalyzer dex packages (crosscheck) | 4–15 s | 318–450 MB |

## Testes

```
python -m unittest discover -s tests            # unitários (sem SDK)
APK_SAMPLES_DIR=... ANDROID_HOME=... python -m unittest discover -s tests   # + amostras
```
Com `APK_SAMPLES_DIR`, os testes rodam todos os fatos em cada APK da pasta e verificam: tudo `ok`,
envelope, contraprova sem divergência, nomes das `.so` e estouro de heap virando erro. Expectativas
específicas de cada APK (chamadas, URLs, pacote, certificado) ficam num arquivo **local**, fora do projeto:
`APK_SAMPLES_DIR/expectations.json` (ou `APK_FACTS_EXPECTATIONS`). Formato:

```json
{"app.apk": {"manifest_package": "com.exemplo", "schemes_verified": ["v2"],
             "calls": [{"caller_class": "com.exemplo.A", "callee_class": "dalvik.system.DexClassLoader",
                        "callee_method": "<init>", "match": "class"}],
             "byte_array_urls_prefix": ["https://"], "strings_count": 0}}
```
`APK_FACTS_CONFIG` aponta a configuração de alvos usada nos testes (padrão: a do pacote).

## Licença

MIT. Veja `LICENSE`.
