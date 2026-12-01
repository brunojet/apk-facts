"""Fato `manifest`: `apkanalyzer manifest print` (XML oficial) convertido para JSON.

O Python so converte o XML (xml.etree, biblioteca padrao). `summary` sao leituras diretas de
atributos, com o valor bruto; atributo ausente = null (nenhum valor padrao e deduzido)."""
import xml.etree.ElementTree as ET

from .. import proc, toolchain
from ..common import tool_record

NAME = "manifest"
LIMITS = ["atributo ausente aparece como null; valores padrao do Android NAO sao deduzidos"]

NS = {"http://schemas.android.com/apk/res/android": "android",
      "http://schemas.android.com/tools": "tools"}
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")


def _name(qname):
    if qname.startswith("{"):
        uri, local = qname[1:].split("}", 1)
        return f"{NS.get(uri, '{' + uri + '}')}:{local}"
    return qname


def _tree(el):
    node = {"tag": _name(el.tag), "attrs": {_name(k): v for k, v in el.attrib.items()}}
    kids = [_tree(c) for c in el]
    if kids:
        node["children"] = kids
    return node


def _summary(root):
    a = lambda el, k: el.get("{http://schemas.android.com/apk/res/android}" + k)  # noqa: E731
    sdk = root.find("uses-sdk")
    app = root.find("application")
    comps = []
    for kind in COMPONENTS:
        for el in (app.findall(kind) if app is not None else []):
            comps.append({"kind": kind, "name": a(el, "name"), "exported": a(el, "exported"),
                          "permission": a(el, "permission"), "enabled": a(el, "enabled"),
                          "intent_filters": len(el.findall("intent-filter"))})
    return {
        "package": root.get("package"),
        "version_code": a(root, "versionCode"),
        "version_name": a(root, "versionName"),
        "min_sdk": a(sdk, "minSdkVersion") if sdk is not None else None,
        "target_sdk": a(sdk, "targetSdkVersion") if sdk is not None else None,
        "uses_permissions": sorted(a(e, "name") for e in root.iter() if e.tag in ("uses-permission", "uses-permission-sdk-23")),
        "permissions_declared": sorted(a(e, "name") for e in root.findall("permission")),
        "application": {k: a(app, k) for k in ("debuggable", "allowBackup", "usesCleartextTraffic",
                                                "networkSecurityConfig", "sharedUserId", "testOnly", "name")}
        if app is not None else None,
        "shared_user_id": a(root, "sharedUserId"),
        "components": comps,
    }


def extract(ctx):
    tool = toolchain.apkanalyzer()
    res = proc.run(tool, ["manifest", "print", ctx.apk_path])
    root = ET.fromstring(res.stdout)
    return {"summary": _summary(root), "tree": _tree(root)}, [tool_record(tool, res)]
