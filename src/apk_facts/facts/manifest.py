"""Fato `manifest`: o AndroidManifest.xml (apkanalyzer manifest print) como arvore JSON + `summary`.

Parse seguro e conversao ficam em tools.xmltree. Aqui so ha o `summary`: leituras diretas de
atributos, com o valor bruto; atributo ausente = null (nenhum valor padrao e deduzido)."""
from ..envelope import Extraction, tool_record
from ..tools import xmltree
from ..tools.android import apkanalyzer, locate
from ..tools.xmltree import attr

NAME = "manifest"
LIMITS = ["atributo ausente aparece como null; valores padrao do Android NAO sao deduzidos",
          "caractere proibido no XML vira U+FFFD e e contado em invalid_xml_chars_replaced"]

COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")


def _names(elements):
    """android:name de cada elemento, ordenado; elemento sem o atributo entra como null (no fim)."""
    return sorted((attr(e, "name") for e in elements), key=lambda n: (n is None, n or ""))


def _summary(root):
    sdk = root.find("uses-sdk")
    app = root.find("application")
    comps = []
    for kind in COMPONENTS:
        for el in (app.findall(kind) if app is not None else []):
            comps.append({"kind": kind, "name": attr(el, "name"), "exported": attr(el, "exported"),
                          "permission": attr(el, "permission"), "enabled": attr(el, "enabled"),
                          "intent_filters": len(el.findall("intent-filter"))})
    return {
        "package": root.get("package"),
        "version_code": attr(root, "versionCode"),
        "version_name": attr(root, "versionName"),
        "min_sdk": attr(sdk, "minSdkVersion"),
        "target_sdk": attr(sdk, "targetSdkVersion"),
        "uses_permissions": _names(e for e in root.iter() if e.tag in ("uses-permission", "uses-permission-sdk-23")),
        "permissions_declared": _names(root.findall("permission")),
        "application": {k: attr(app, k) for k in ("debuggable", "allowBackup", "usesCleartextTraffic",
                                                   "networkSecurityConfig", "sharedUserId", "testOnly", "name")}
        if app is not None else None,
        "shared_user_id": attr(root, "sharedUserId"),
        "components": comps,
    }


def extract(ctx):
    tool = locate.apkanalyzer()
    res = apkanalyzer.manifest_print(tool, ctx.apk_path)
    root, report = xmltree.parse(res.stdout)
    return Extraction({"summary": _summary(root), "tree": xmltree.to_tree(root),
                       "invalid_xml_chars_replaced": report["invalid_chars_replaced"]}, [tool_record(tool, res)])
