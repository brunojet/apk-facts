"""Fato `classes`: tabela de classes definidas no APK (superclasse, interfaces, flags)."""
from ....tools.dexlib2.engine import Detector, js
from ..targets import java_name


class Classes(Detector):
    NAME = "classes"

    def __init__(self, cfg, jv):
        self.classes = []

    def on_class(self, dex, cls, desc):
        sup = cls.getSuperclass()
        self.classes.append({"dex": dex, "class": java_name(desc), "superclass": java_name(js(sup)) if sup else None,
                             "interfaces": [java_name(js(i)) for i in cls.getInterfaces()],
                             "access_flags": int(cls.getAccessFlags())})

    def result(self):
        return {"classes": self.classes}
