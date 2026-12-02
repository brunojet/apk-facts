"""Localiza as ferramentas pelas variaveis de ambiente padrao do Android SDK.

Ordem de busca de cada ferramenta:
  1. override explicito  APK_FACTS_<FERRAMENTA>   (caminho do executavel ou do jar)
  2. ANDROID_HOME / ANDROID_SDK_ROOT  (+ ANDROID_BUILD_TOOLS_VERSION, ANDROID_CMDLINE_TOOLS_VERSION)
  3. ANDROID_NDK_HOME / ANDROID_NDK_ROOT, ou ANDROID_HOME/ndk/<maior versao>
  4. PATH

JVM: JAVA_HOME (ou java no PATH). Toda JVM roda com -Xmx de APK_FACTS_JVM_XMX (padrao 512m).
"""
import glob
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

from .. import process

EXE = ".exe" if os.name == "nt" else ""
APKANALYZER_MAIN = "com.android.tools.apk.analyzer.ApkAnalyzerCli"
JAVA_VERSION_TIMEOUT = 30  # segundos


class ToolNotFound(RuntimeError):
    pass


@dataclass
class Tool:
    name: str
    argv: list
    version: str = ""
    env: dict = field(default_factory=dict)


def jvm_xmx():
    v = os.environ.get("APK_FACTS_JVM_XMX", "512m")
    if not re.fullmatch(r"\d+[kKmMgG]?", v):
        raise ValueError(f"APK_FACTS_JVM_XMX invalido: {v!r}")
    return v


def _vkey(name):
    """'35.0.0' -> [(1, 35), (1, 0), (1, 0)]; parte nao numerica vira (0, texto): nomes mistos
    (ex.: 35.0.0 e android-4.4W) continuam comparaveis, e nome que comeca com texto fica abaixo das versoes."""
    return [(1, int(x)) if x.isdigit() else (0, x) for x in re.split(r"[.\-]", name)]


def _highest(paths):
    return sorted(paths, key=lambda p: _vkey(os.path.basename(p.rstrip("/\\"))))[-1] if paths else None


def sdk_root():
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        v = os.environ.get(var)
        if v and os.path.isdir(v):
            return v
    return None


def _props(path):
    """source.properties -> {chave: valor}; arquivo ausente ou ilegivel = {}."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return _parse_props(f)
    except OSError:
        return {}


def _parse_props(lines):
    pairs = (line.split("=", 1) for line in lines if "=" in line)
    return {k.strip(): v.strip() for k, v in pairs}


def java_home():
    v = os.environ.get("JAVA_HOME")
    return v if v and os.path.isdir(v) else None


def java():
    over = os.environ.get("APK_FACTS_JAVA")
    if over:
        return over
    jh = java_home()
    if jh:
        p = os.path.join(jh, "bin", "java" + EXE)
        if os.path.isfile(p):
            return p
    p = shutil.which("java")
    if p:
        return p
    raise ToolNotFound("java nao encontrado (defina JAVA_HOME)")


def java_version():
    """Versao maior do Java (ex.: 17, 21), ou None se nao der para ler (inclusive se travar)."""
    try:
        p = subprocess.run([java(), "-version"], capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, timeout=JAVA_VERSION_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None
    m = re.search(r'version "(\d+)(?:\.(\d+))?', p.stderr + p.stdout)
    if not m:
        return None
    major = int(m.group(1))
    return int(m.group(2)) if major == 1 and m.group(2) else major


def build_tools_dir():
    root = sdk_root()
    if not root:
        return None
    ver = os.environ.get("ANDROID_BUILD_TOOLS_VERSION")
    if ver:
        d = os.path.join(root, "build-tools", ver)
        if not os.path.isdir(d):
            raise ToolNotFound(f"ANDROID_BUILD_TOOLS_VERSION={ver} nao existe em {root}/build-tools")
        return d
    return _highest(glob.glob(os.path.join(root, "build-tools", "*")))


def cmdline_tools_dir():
    root = sdk_root()
    if not root:
        return None
    ver = os.environ.get("ANDROID_CMDLINE_TOOLS_VERSION")
    base = os.path.join(root, "cmdline-tools")
    if ver:
        d = os.path.join(base, ver)
        if not os.path.isdir(d):
            raise ToolNotFound(f"ANDROID_CMDLINE_TOOLS_VERSION={ver} nao existe em {base}")
        return d
    if os.path.isdir(os.path.join(base, "latest")):
        return os.path.join(base, "latest")
    return _highest(glob.glob(os.path.join(base, "*")))


def ndk_dir():
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        v = os.environ.get(var)
        if v and os.path.isdir(v):
            return v
    root = sdk_root()
    return _highest(glob.glob(os.path.join(root, "ndk", "*"))) if root else None


def apksigner():
    xmx = f"-Xmx{jvm_xmx()}"
    over = os.environ.get("APK_FACTS_APKSIGNER")
    if over:
        argv = [java(), xmx, "-jar", over] if over.endswith(".jar") else [over]
        return Tool("apksigner", argv, os.path.basename(over))
    bt = build_tools_dir()
    if bt:
        jar = os.path.join(bt, "lib", "apksigner.jar")
        if os.path.isfile(jar):
            return Tool("apksigner", [java(), xmx, "-jar", jar], "build-tools " + os.path.basename(bt))
    p = shutil.which("apksigner")
    if p:
        return Tool("apksigner", [p], "PATH " + p)
    raise ToolNotFound("apksigner nao encontrado (ANDROID_HOME/build-tools/<v>/lib/apksigner.jar)")


def apkanalyzer():
    """apkanalyzer do cmdline-tools, chamado como o launcher oficial faz (bin/apkanalyzer[.bat]):
    java -Dcom.android.sdklib.toolsdir=<cmdline-tools> -cp lib/apkanalyzer-classpath.jar ApkAnalyzerCli.
    Chamar o java direto permite fixar o -Xmx. Exige Java 17+."""
    xmx = f"-Xmx{jvm_xmx()}"
    d = os.environ.get("APK_FACTS_APKANALYZER_HOME") or cmdline_tools_dir()
    if not d:
        raise ToolNotFound("cmdline-tools nao encontrado (ANDROID_HOME/cmdline-tools/<v>)")
    jar = os.path.join(d, "lib", "apkanalyzer-classpath.jar")
    if not os.path.isfile(jar):
        raise ToolNotFound(f"apkanalyzer nao encontrado em {jar}")
    rev = _props(os.path.join(d, "source.properties")).get("Pkg.Revision", "?")
    return Tool("apkanalyzer", [java(), xmx, f"-Dcom.android.sdklib.toolsdir={d}", "-cp", jar, APKANALYZER_MAIN],
                f"cmdline-tools {rev}")


def _llvm(name):
    over = os.environ.get("APK_FACTS_" + name.upper().replace("-", "_"))
    if over:
        return Tool(name, [over], over)
    nd = ndk_dir()
    if nd:
        hits = glob.glob(os.path.join(nd, "toolchains", "llvm", "prebuilt", "*", "bin", name + EXE))
        if hits:
            rev = _props(os.path.join(nd, "source.properties")).get("Pkg.Revision", "?")
            return Tool(name, [hits[0]], f"ndk {rev}")
    p = shutil.which(name) or _system_llvm(name)
    if p:
        return Tool(name, [p], "PATH " + p)
    raise ToolNotFound(f"{name} nao encontrado (ANDROID_NDK_HOME ou PATH)")


def _system_llvm(name, base="/usr/lib"):
    """<base>/llvm-<N>/bin/<name> da maior versao N (pacotes llvm-N do Linux), ou None."""
    hits = [d for d in glob.glob(os.path.join(base, "llvm-*")) if os.path.isfile(os.path.join(d, "bin", name))]
    newest = _highest(hits)
    return os.path.join(newest, "bin", name) if newest else None


def llvm_readelf():
    return _llvm("llvm-readelf")


def llvm_nm():
    return _llvm("llvm-nm")


# jars que o processo Python carrega via JPype (dexlib2 e dependencias)
_SMALI_JARS = (("com", "android", "tools", "smali", "smali-dexlib2"),
               ("com", "android", "tools", "smali", "smali-util"))
_DEP_JARS = (("com", "google", "guava", "guava"), ("com", "google", "guava", "failureaccess"))


def dexlib2_classpath():
    """Jars da dexlib2 (e smali-util) + guava. APK_FACTS_DEXLIB2_CLASSPATH (separado por os.pathsep)
    ou os jars que ja vem no cmdline-tools do SDK (lib/external/...)."""
    v = os.environ.get("APK_FACTS_DEXLIB2_CLASSPATH")
    return _classpath_from_env(v) if v else _classpath_from_sdk()


def _classpath_from_env(value):
    jars = [j for j in value.split(os.pathsep) if j]
    missing = [j for j in jars if not os.path.isfile(j)]
    if missing:
        raise ToolNotFound(f"APK_FACTS_DEXLIB2_CLASSPATH: arquivos ausentes {missing}")
    return jars


def _newest_jars(ext, parts):
    """Jars da maior versao em lib/external/<parts>/<versao>/ (vazio se nao houver)."""
    hit = _highest(glob.glob(os.path.join(ext, *parts, "*")))
    return glob.glob(os.path.join(hit, "*.jar")) if hit else []


def _classpath_from_sdk():
    d = os.environ.get("APK_FACTS_APKANALYZER_HOME") or cmdline_tools_dir()
    if not d:
        raise ToolNotFound("dexlib2 nao encontrada (APK_FACTS_DEXLIB2_CLASSPATH ou ANDROID_HOME/cmdline-tools)")
    ext = os.path.join(d, "lib", "external")
    jars = []
    for parts in _SMALI_JARS + _DEP_JARS:
        jars += _newest_jars(ext, parts)
    if not any("smali-dexlib2" in os.path.basename(j) for j in jars):
        raise ToolNotFound(f"smali-dexlib2 nao encontrada em {ext}")
    return jars


def dexlib2_version(jars=None):
    for j in jars or dexlib2_classpath():
        m = re.match(r"smali-dexlib2-(.+)\.jar$", os.path.basename(j))
        if m:
            return m.group(1)
    return "?"


def doctor():
    """Estado de cada ferramenta: caminho/versao ou o erro."""
    out = {}
    for name, fn in (("java", lambda: f"{java()} (Java {java_version()})"),
                     ("apksigner", lambda: apksigner().version),
                     ("apkanalyzer", lambda: apkanalyzer().version),
                     ("llvm-readelf", lambda: llvm_readelf().version),
                     ("llvm-nm", lambda: llvm_nm().version),
                     ("dexlib2", lambda: "dexlib2 " + dexlib2_version()),
                     ("jvm_xmx", jvm_xmx),
                     ("timeout", lambda: f"{process.default_timeout()}s"),
                     ("max_output", lambda: f"{process.default_max_output() // (1024 * 1024)} MB")):
        try:
            out[name] = {"ok": True, "info": fn()}
        except Exception as e:  # doctor relata, nao decide
            out[name] = {"ok": False, "info": str(e)}
    for lib in ("jpype", "cryptography"):
        try:
            out[lib] = {"ok": True, "info": __import__(lib).__version__}
        except ImportError as e:
            out[lib] = {"ok": False, "info": str(e)}
    jv = out["java"]["ok"] and java_version()
    if jv and jv < 17:
        out["apkanalyzer"] = {"ok": False, "info": f"exige Java 17+ (encontrado {jv})"}
    return out
