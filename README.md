# apk-facts 1.0

Extrai **fatos** de um APK em JSON, um arquivo por fato, **sem decisão**. As decisões ficam nos gates.
O projeto é Python: ele só chama ferramentas oficiais (ou a melhor disponível) e grava o que elas
entregam. Não há código Java nem leitor de formato binário escrito à mão (certificado X.509: lib
`cryptography`).

## Ferramentas

| Ferramenta | Origem | Fato | Como é usada |
|---|---|---|---|
| `apkanalyzer` | SDK cmdline-tools | `manifest` | `manifest print` → XML → JSON (`xml.etree`) |
| `apksigner` | SDK build-tools | `signature` | `verify -v --print-certs` (+ `--print-certs-pem` se a versão tiver) |
| `dexlib2` | smali 3.x (Google), vem no cmdline-tools | `calls`, `classes`, `byte_arrays`, `strings`, `constants` | API chamada do Python via **JPype**, num processo filho |
| `llvm-readelf` / `llvm-nm` | NDK | `native_libs` | `--elf-output-style=JSON`; `nm -D --format=posix` |
| `cryptography` | lib Python (PyPA) | `signature` | descreve cada certificado PEM que o apksigner entrega |
| `zipfile` / `hashlib` | Python stdlib | `files` | lista, tamanhos, sha256, magic |
| `apkanalyzer` | SDK cmdline-tools | `crosscheck` (opcional) | `dex packages` comparado com `calls` |

## Fatos

| Fato | Conteúdo | O que **não** prova (campo `limits`) |
|---|---|---|
| `files` | cada entrada do APK: nome, tamanhos, compressão, sha256, 4 primeiros bytes (magic) | — |
| `signature` | verifica?, esquemas v1/v2/v3/v3.1/v4, signatários, digests e chave; `certificates`: titular/CN, emissor, autoassinado, série, validade (`not_before`/`not_after`, UTC), algoritmo de assinatura, chave, sha256/sha1; saída bruta | validade não é comparada com a data de hoje (decisão do gate) |
| `manifest` | árvore completa + leituras diretas (pacote, SDKs, permissões, componentes) | atributo ausente = `null`; nenhum padrão do Android é deduzido |
| `calls` | chamadas **diretas** a APIs-alvo: quem chama, API chamada, nº de ocorrências | ausência não prova ausência (reflexão, código carregado em execução, nativo) |
| `classes` | classes do APK: superclasse, interfaces, flags | classes do Android/Java não estão na tabela |
| `byte_arrays` | arrays de bytes que, lidos como texto, contêm `http://`/`https://` (+ hex) | bytes cifrados não aparecem; array acima de 1 MB não é lido (contado em `dex_stats[].byte_arrays_over_limit`) |
| `strings` | strings constantes **iguais** ao nome de uma classe-alvo (`a.b.C`, `a/b/C` ou `La/b/C;`), com quem as usa; `groups` traz todos os grupos da classe, na ordem da configuração (`group` = o primeiro) | nome cifrado ou montado por partes não aparece |
| `constants` | campos `static final` com valor constante nas classes dos prefixos de `constant_targets` (ex.: `BuildConfig.VERSION_NAME` de um SDK) | constante que o R8 copiou para o uso e removeu, campo atribuído em `<clinit>` e classe ofuscada não aparecem |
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

Os fatos do DEX (`calls`, `classes`, `byte_arrays`, `strings`, `constants`) registram em `observed_targets`
a configuração usada (alvos e sha256 do arquivo), para o consumidor conferir que o que ele exige foi de
fato observado.

### Configuração: qual chave alimenta qual fato
Todos os detectores rodam sempre; a configuração só diz o que cada um procura. Seção vazia = nada
encontrado e nenhum custo de loop.

| Chave | Fato | Exemplo |
|---|---|---|
| `call_targets` | `calls` | `"payment_sdk": {"class_prefixes": ["com.exemplo.sdk."]}` ou `{"methods": {"a.b.C": ["m"]}}` |
| `string_targets` | `strings` | `"dynamic_code_loading": ["dalvik.system.DexClassLoader"]` |
| `constant_targets` | `constants` | `"payment_sdk": {"class_prefixes": ["com.exemplo.sdk."]}` |
| `byte_arrays` | `byte_arrays` | `{"hex_max_bytes": 4096}` |
| — | `classes` | sempre a tabela inteira |

O nome do grupo é livre e vai junto em cada achado. Exemplo de saída de `constants`:
`{"class": "com.exemplo.sdk.BuildConfig", "field": "VERSION_NAME", "type": "java.lang.String", "value": "4.3.23", "groups": ["payment_sdk"]}`.
Qual campo é "a versão" é decisão do consumidor.

### Passada pelo DEX: motor e detectores
- `tools/dexlib2/engine.py` (motor): percorre a tabela de classes de todas as DEX, pede a cada detector que consulte
  os índices da DEX (`index`) e faz **um** loop de instruções por DEX, só se algum detector pediu,
  entregando a cada um apenas os opcodes que ele declarou. Não conhece nenhuma regra.
- `tools/dexlib2/jvm.py`: liga a JVM e abre as DEX do APK; `tools/dexlib2/client.py`: roda o processo filho.
- `facts/dex/detectors/` (regras): um módulo por fato, cada um implementa `Detector`
  (`on_class`, `index`, `opcodes` + `on_instruction`, `dex_stats`, `result`).
- `facts/dex/dexpass.py`: o processo filho; só junta JVM, detectores (com a configuração) e motor.

Novo fato do DEX = novo módulo em `facts/dex/detectors/` (classe com `NAME` = nome do fato) incluído em
`DETECTORS`; o motor não muda. Detector do tipo "procura na tabela da DEX e conta onde aparece" (como
`calls` e `strings`) herda `TableIndexed` e usa `SiteCounter` (`tools/dexlib2/indexed.py`): só define o que
procurar (`find_in_table`), o nome do número em `dex_stats` (`STAT_KEY`) e os campos de cada achado. O processo filho monta só os detectores dos fatos pedidos (`--only`): pedir
só `classes` não faz loop de instruções; `dex_stats` traz os números dos detectores que rodaram.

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

## Organização do código

```
apk_facts/
  cli.py  runner.py
  preflight.py         confere APK, configuração e pasta de saída ANTES de qualquer ferramenta
  envelope.py          formato do JSON dos fatos + registro das ferramentas + erro estruturado + status
  runlog.py            run.json: status global da execucao (running ate o fim)
  output.py            gravacao atomica dos JSON
  facts/               NEGÓCIO: um módulo por fato (o que extrair, limits, montagem do JSON)
    dex/               os 5 fatos do DEX: extract (__init__), regras (detectors/), alvos (targets),
                       processo filho (dexpass)
  tools/               tudo que NÃO é regra de negócio; nunca importa facts/
    process/           executar ferramenta: timeout, limite de saída, árvore de processos (Windows e Linux)
    xmltree/           XML de ferramenta → árvore JSON, com as regras de segurança num lugar só
    apkzip/            abrir o APK com limites contra zip bomb, ler entradas, extrair para temporário
    dexlib2/           motor da passada pelo DEX (engine), JVM (jvm) e processo filho (client)
    x509/              certificado PEM → dict (lib cryptography)
    android/           adaptadores do SDK/NDK: locate (onde estão), apksigner, apkanalyzer, llvm
```
Regra: os fatos só usam `tools/`; mudança de formato de saída de uma ferramenta (ex.: apksigner 36+)
se corrige no adaptador em `tools/android/`, sem tocar no fato. `tests/` espelha essa estrutura.

### XML (`tools/xmltree`)
Todo fato que lê XML usa `xmltree.parse` + `xmltree.to_tree`; nenhum faz parse ou limpeza por conta
própria. `parse` recusa DTD/entidades (`<!DOCTYPE`, `<!ENTITY`: billion laughs, entidade externa),
independente da versão do expat; troca caractere proibido no XML 1.0 por `U+FFFD` e conta as trocas
(`invalid_xml_chars_replaced` no fato); e recusa profundidade acima de 64 (manifests reais têm ~5 níveis). `to_tree` não usa
recursão e guarda o texto dos elementos (`"text"`), necessário em XML de recurso como o network
security config (`<domain>exemplo.com</domain>`).

## Envelope de todo JSON

`schema` (`apk-facts/4`), `generator` (`{"name": "apk-facts", "version": "1.0.0"}`), `section`, `apk.sha256`, `generated_at`, `seconds`, `tools` (nome, versão, tempo e
**pico de memória** de cada execução), `limits`, `status`, `ok`, `issues`, `error`, `error_detail` e `data`.

`status` de cada fato (do melhor ao pior):

| status | quer dizer | `ok` | `data` |
|---|---|---|---|
| `complete` | rodou inteiro; `count=0` = **não existe** (ex.: APK sem `.so`) | true | sim |
| `partial` | rodou, mas algum item ficou sem leitura: cada um está em `issues` | true | sim |
| `error` | o fato falhou (inclusive estouro de heap da JVM); motivo em `error`/`error_detail` | false | null |
| `refused` | entrada inválida (preflight): nenhuma ferramenta rodou | false | null |

`ok` continua existindo (dados utilizáveis); quem precisa de certeza olha `status`. Cada item de `issues`
tem `item` (o que não foi lido) e `reason`, por exemplo
`{"item": "lib/arm64-v8a/libx.so", "tool": "llvm-nm", "reason": "exit_code", "returncode": 1, "stderr_tail": "..."}`.
Hoje geram `partial`: `native_libs` (llvm com código ≠ 0 ou saída ilegível numa biblioteca) e
`byte_arrays` (array acima de 1 MB, `reason: "over_limit"`).

### Status global: `run.json`
Com `--out-dir`, o `run.json` é gravado **no início** com `"status": "running"`, reescrito a cada fato e no
fim com o status geral (o mais grave entre os fatos) e o `exit_code`. Se o processo morrer no meio, ele
fica em `running`: a execução está incompleta, sem precisar adivinhar pelos JSON que sobraram.
Nos fatos do DEX o resumo traz também o `config_sha256` da cópia congelada que o processo filho leu (o
`config_sha256` do topo é o do arquivo no início da execução; se forem diferentes, a configuração mudou no meio).
Falha ao gravar o JSON de um fato (disco cheio, sem permissão) vira `status=error` nesse fato com stage
`write`, e a execução segue. Subpastas temporárias `.apkfacts-*` com mais de 60 s, deixadas por uma execução
morta, são apagadas no início da próxima com a mesma pasta de saída.
```json
{"schema": "apk-facts/4", "generator": {"name": "apk-facts", "version": "1.0.0"}, "kind": "run", "status": "partial", "exit_code": 5,
 "apk": {"file": "app.apk", "sha256": "..."}, "config_sha256": "...", "sections": ["files", "..."],
 "started_at": "...", "finished_at": "...", "seconds": 41.2, "problems": [],
 "facts": {"native_libs": {"status": "partial", "file": "native_libs.json", "count": 3, "issues": 1,
                           "seconds": 2.1, "error": null}}}
```

`error` é uma linha (compatibilidade). `error_detail` é o mesmo erro estruturado:
- falha de ferramenta: `{"type": "ToolError", "tool", "reason": "exit_code"|"timeout"|"output_limit",
  "returncode", "seconds", "stdout_tail", "stderr_tail", "message", "stage": "extract"}`; os `*_tail` são
  as últimas linhas inteiras (até 4000 caracteres) e `message` traz a última linha útil (ex.: a exceção);
- entrada inválida: `{"type": "PreflightError", "problems": [...], "stage": "preflight"}`;
- falha ao gravar o JSON do fato: `{"type": "OSError", "message", "stage": "write"}`;
- outro erro: `{"type", "message", "stage"}`.

### Entrada inválida para tudo antes (preflight)
Antes de qualquer ferramenta: o APK existe, é arquivo, não é vazio, é zip, respeita os limites contra zip
bomb e tem `AndroidManifest.xml`; a configuração é JSON e os tipos de `call_targets`, `string_targets`,
`constant_targets`, `byte_arrays` e `api_level` estão certos; `APK_FACTS_JVM_XMX` (fatos com JVM),
`APK_FACTS_TIMEOUT` e `APK_FACTS_MAX_OUTPUT_MB` (fatos com ferramenta externa) são válidos; a pasta de saída (e o arquivo de `--out`) aceita escrita; o
`crosscheck` sozinho acha o `calls.json`, e junto com `calls` tem pasta de saída (lê o `calls.json`
recém-gerado, nunca um antigo; um `calls.json` de outro schema, de outra seção ou gerado com outra configuração é recusado). Se algo falha, nenhuma ferramenta roda: cada fato pedido sai
com `status=refused` (stage `preflight`), o `run.json` sai `refused` com os `problems`, a CLI lista os
problemas e sai com código 3.

## Uso

```
pip install -e .                    # dependências: JPype1, cryptography
apk-facts doctor                    # ferramentas encontradas e versões
apk-facts run app.apk --out-dir fatos/                 # todos os fatos (sem crosscheck)
apk-facts run app.apk --out-dir fatos/ --crosscheck    # + contraprova
apk-facts calls app.apk --out calls.json               # um fato
apk-facts constants app.apk --config minha.json         # constantes das classes-alvo
apk-facts-calls app.apk                                # idem, executável dedicado
apk-facts crosscheck app.apk --facts-dir fatos/
```
Todos os comandos têm `--help`. Saída (status mais grave): 0 = `complete`; 5 = `partial` (algum item sem
leitura, ver `issues`); 4 = `error` (algum fato falhou); 3 = `refused`, erro de uso ou entrada inválida
(nenhuma ferramenta roda).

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
| `APK_FACTS_TIMEOUT`, `APK_FACTS_MAX_OUTPUT_MB` | limites por execução de ferramenta (300 s, 256 MB de stdout + stderr) |
| `APK_FACTS_APKSIGNER`, `APK_FACTS_LLVM_READELF`, `APK_FACTS_LLVM_NM`, `APK_FACTS_JAVA` | overrides |

## Memória e execução

As ferramentas rodam em sequência: files → signature → manifest → dexlib2 → native_libs
(→ crosscheck). No máximo **uma JVM viva por vez**. A JVM da dexlib2 roda num processo Python
filho, que termina ao fim da etapa, com `-Xmx` e `-XX:+ExitOnOutOfMemoryError`.

Toda ferramenta roda por `apk_facts/tools/process` (`run(tool, args)`), que usa `ChildProcess`: a árvore
inteira do processo (filho e netos) morre no timeout, no limite de saída, ao fim normal (órfãos são
varridos) e em erro ou Ctrl+C do chamador. Linux/macOS: sessão própria + `killpg`, e só uma thread
recolhe o processo. Windows: Job Object + varredura pelo PID do pai (pega o Python da Microsoft Store,
cujo interpretador nasce fora do Job). Pico de memória: `rusage` no Linux/macOS, working set no
Windows (do processo filho direto: com launcher de venv/Store, é o do launcher).

Se o próprio apk-facts for encerrado no meio, as ferramentas morrem junto:

| como o apk-facts morre | Windows | Linux | macOS |
|---|---|---|---|
| fim normal, erro, Ctrl+C | `with` mata a árvore | idem | idem |
| SIGTERM / SIGHUP / Ctrl+Break (kill, `docker stop`, terminal fechado) | Job (KILL_ON_JOB_CLOSE) | `exit_on_signals()` na CLI: vira `SystemExit` e o `with` mata a árvore | idem Linux |
| morto à força (TerminateProcess, SIGKILL, OOM killer) | Job fecha junto com o processo e mata tudo | filho nasce com `PR_SET_PDEATHSIG=SIGKILL` | **não coberto** (sem equivalente) |

Validado com pai real morto no meio de `process.run` (Windows e Linux/WSL; `tests/tools/process/test_shutdown.py`
e `test_posix.py`). Limites: no Linux, com SIGKILL, só o filho direto tem PDEATHSIG (vale após `exec`;
as ferramentas atuais fazem `exec` ou são um processo só, e a JVM da dexlib2 roda dentro do filho Python);
quem usa `apk_facts.run()` como biblioteca trata os sinais do próprio processo (pode chamar
`tools.process.exit_on_signals()` na thread principal).

Medido nas 3 amostras (40–71 MB), com Java 21:

| Etapa | Tempo | Pico |
|---|---|---|
| apksigner | 0,4–1,6 s | 75–225 MB |
| apkanalyzer manifest | ~1 s | ~95 MB |
| dexlib2 (todos os fatos do DEX) | 12–16 s | 213–271 MB |
| llvm-readelf/nm (todas as `.so`) | 1,6–7 s | ~50–60 MB |
| apkanalyzer dex packages (crosscheck) | 4–15 s | 318–450 MB |

## Testes

```
python -m unittest                                    # unitários (sem SDK), na raiz do projeto
APK_SAMPLES_DIR=... ANDROID_HOME=... python -m unittest   # + amostras (tests/test_samples.py)
```

Cobertura (linha + ramo, mínimo 90%, alvo 100%; configuração em `pyproject.toml`):
```
pip install -e .[dev]
python -m coverage run -m unittest discover -s tests -t .
python -m coverage combine && python -m coverage report
```
`_posix.py` só roda no Linux e `_windows.py` só no Windows: para o total real, rode nos dois e junte os
arquivos `.coverage.*` com `coverage combine`. Só no Windows o relatório fica em 99%: faltam apenas
`_posix.py` e o import dele em `child.py`. Os caminhos de erro da API do Windows são testados com o kernel32
simulado (`tests/tools/process/test_windows.py`). O bloco `if __name__ == "__main__":` fica fora da medição.
As ferramentas do SDK são trocadas nos testes unitários por
`tests/fake_tool.py` (processo de verdade com saída pronta) e o APK por `tests/fake_apk.py` (zip criado na hora).

Travas automáticas (rodam junto com os testes, só com a biblioteca padrão):
- `tests/test_complexity.py`: toda função de `src/apk_facts` com complexidade ciclomática ≤ 10, no máximo
  3 blocos aninhados (`elif` não conta) e no máximo 2 loops aninhados. Passou disso, quebre em funções com nome.
- `tests/test_repository.py`: todo arquivo do projeto termina com quebra de linha.
`tests/` espelha `src/apk_facts/`: um arquivo de teste por módulo (`tests/facts/dex/detectors/test_calls.py`
testa `facts/dex/detectors/calls.py`). Motor e detectores são testados sem JVM, com os objetos falsos de
`tests/tools/dexlib2/fakes.py` (genéricos) e `tests/facts/dex/fakes.py` (opcodes dos detectores). Os
certificados dos testes de `x509` e `signature` são gerados na hora.

### Segurança e qualidade
```
ruff check .                      # lint: erros, imports, bugs comuns, modernização e regras de segurança
bandit -c pyproject.toml -r src   # SAST: cada achado traz o CWE
pip-audit .                       # SCA: CVEs conhecidos nas dependências (precisa de internet)
```
Configuração no `pyproject.toml`. Quando um achado não se aplica, a justificativa fica **na linha**
(`# noqa: S603  # nosec B603`, com o motivo no comentário acima). Exemplos: `subprocess` com argv em lista e
sem shell (CWE-78); SHA-1 só como impressão digital do certificado (CWE-327); XML com DTD e `<!ENTITY`
recusados antes do parse (CWE-20/776). Fora do alcance dessas ferramentas: os JARs da dexlib2 e as ferramentas
do Android SDK (não são pacotes Python).

### Esteira (`.github/workflows/ci.yml`)
Roda em push para `feature/**` e para `main`, e em PR para `main`:
1. testes no Linux (Python 3.10 e 3.12) e no Windows (3.12);
2. cobertura dos três juntada (`coverage combine`), mínimo de 90%: o `_posix.py` entra pelo Linux e o
   `_windows.py` pelo Windows;
3. ruff, bandit e pip-audit;
4. num branch `feature/...` com tudo verde e sem PR aberto, abre o PR para a `main` (sem merge automático).
   Para isso, o repositório precisa de *Settings → Actions → General → Allow GitHub Actions to create and
   approve pull requests*.

As actions são fixadas pelo SHA do commit (a versão fica no comentário): uma tag trocada não muda o que roda.

Com `APK_SAMPLES_DIR`, os testes rodam todos os fatos em cada APK da pasta e verificam: tudo `ok`,
envelope, contraprova sem divergência, nomes das `.so` e estouro de heap virando erro. Expectativas
específicas de cada APK (chamadas, URLs, pacote, certificado) ficam num arquivo **local**, fora do projeto:
`APK_SAMPLES_DIR/expectations.json` (ou `APK_FACTS_EXPECTATIONS`). Formato:

```json
{"app.apk": {"manifest_package": "com.exemplo", "schemes_verified": ["v2"],
             "calls": [{"caller_class": "com.exemplo.A", "callee_class": "dalvik.system.DexClassLoader",
                        "callee_method": "<init>", "match": "class"}],
             "byte_array_urls_prefix": ["https://"], "strings_count": 0,
             "constants": [{"class": "com.exemplo.sdk.BuildConfig", "field": "VERSION_NAME", "value": "1.0"}]}}
```
`APK_FACTS_CONFIG` aponta a configuração de alvos usada nos testes (padrão: a do pacote).

## Licença

MIT. Veja `LICENSE`.
