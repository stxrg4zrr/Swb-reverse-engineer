#!/usr/bin/env python3
"""swbrev: reverse engineer small (max 2 screen) Android projects into a Sketchware Pro .swb backup.

Single-file tool.  Needs: pip install cryptography
  python swbrev.py convert project.zip -o app.swb
  python swbrev.py scan project.zip
  python swbrev.py inspect real.swb
  python swbrev.py profile real.swb -o profile.json
  python swbrev.py selftest
"""
from cryptography.hazmat.primitives import padding
from collections import defaultdict
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

# ===== resources =====
"""Resolve @string/@color/@dimen references from res/values/*.xml."""


class Resources:
    def __init__(self, res_dir: Path):
        self.res_dir = res_dir
        self.strings, self.colors, self.dimens = {}, {}, {}
        vals = res_dir / "values"
        if vals.is_dir():
            for f in sorted(vals.glob("*.xml")):
                try:
                    root = ET.parse(f).getroot()
                except ET.ParseError:
                    continue
                for el in root:
                    name = el.get("name")
                    if not name:
                        continue
                    text = "".join(el.itertext()).strip()
                    if el.tag == "string":
                        self.strings[name] = text.replace("\\n", "\n").replace("\\'", "'")
                    elif el.tag == "color":
                        self.colors[name] = text
                    elif el.tag == "dimen":
                        self.dimens[name] = text

    def resolve(self, value, depth=0):
        if not value or not value.startswith("@") or depth > 5:
            return value
        m = re.match(r"@(?:\w+:)?(string|color|dimen)/(.+)", value)
        if not m:
            return value
        kind, name = m.groups()
        table = {"string": self.strings, "color": self.colors, "dimen": self.dimens}[kind]
        return self.resolve(table.get(name, value), depth + 1)

    def drawables(self):
        """name -> best file for each drawable/mipmap resource (png/jpg/webp)."""
        found = {}
        for d in sorted(self.res_dir.glob("drawable*")) + sorted(self.res_dir.glob("mipmap*")):
            for f in d.iterdir():
                if f.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp"):
                    found.setdefault(f.stem, f)
        return found

# ===== scan =====
"""Locate manifest, activities, layouts and sources inside an app project."""

ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_SCREENS = 2


@dataclass
class Screen:
    activity: str            # fully-qualified class name
    short: str               # e.g. MainActivity
    launcher: bool
    layout_name: str | None = None
    layout_file: Path | None = None
    source_file: Path | None = None


@dataclass
class Project:
    root: Path
    package: str
    app_name: str
    version_code: str
    version_name: str
    res_dir: Path
    screens: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _find_manifest(root: Path) -> Path:
    cands = sorted(root.rglob("AndroidManifest.xml"), key=lambda p: (len(p.parts), str(p)))
    cands = [c for c in cands if "build" not in c.parts and "androidTest" not in c.parts]
    if not cands:
        raise SystemExit("No AndroidManifest.xml found. Is this an Android project?")
    for c in cands:
        if "main" in c.parts:
            return c
    return cands[0]


def _layout_from_smali(root, short, res_dir):
    """APK path: find setContentView's layout id in smali, map it via apktool's public.xml."""
    pub = res_dir / "values" / "public.xml"
    if not pub.exists():
        return None
    ids = {}
    for el in ET.parse(pub).getroot():
        if el.get("type") == "layout" and el.get("id") and el.get("name"):
            ids[int(el.get("id"), 16)] = el.get("name")
    for sm in root.rglob(f"{short}.smali"):
        code = sm.read_text(errors="ignore")
        for m in re.finditer(r"const(?:/high16)?\s+\w+,\s*(0x7f[0-9a-fA-F]+)", code):
            n = int(m.group(1), 16)
            if n in ids:
                return ids[n]
    return None


def scan(root: Path, keep: list[str] | None = None, auto: bool = True) -> Project:
    root = Path(root)
    manifest = _find_manifest(root)
    tree = ET.parse(manifest).getroot()
    pkg = tree.get("package", "com.my.app")
    app = tree.find("application")
    label = (app.get(ANDROID + "label") if app is not None else None) or pkg.split(".")[-1]
    res_dir = manifest.parent / "res"
    proj = Project(root, pkg, label, tree.get(ANDROID + "versionCode", "1"),
                   tree.get(ANDROID + "versionName", "1.0"), res_dir)

    acts = []
    for a in (app.findall("activity") if app is not None else []):
        name = a.get(ANDROID + "name", "")
        if name.startswith("."):
            name = pkg + name
        elif "." not in name:
            name = pkg + "." + name
        launcher = any(c.get(ANDROID + "name") == "android.intent.category.LAUNCHER"
                       for c in a.iter("category"))
        acts.append((name, launcher))
    if not acts:
        raise SystemExit("Manifest declares no <activity>.")

    own = [a for a in acts if a[0].startswith(pkg + ".")]
    if own:
        acts = own  # drop library activities
    acts.sort(key=lambda t: not t[1])  # launcher first
    if keep:
        want = {k.strip() for k in keep} | {k.strip() + "Activity" for k in keep}
        acts = [a for a in acts if a[0].split(".")[-1] in want or a[0] in want]
    if len(acts) > MAX_SCREENS and auto and not keep:
        ranked = sorted(acts, key=lambda a: (not a[1], bool(re.search(r"debug|crash|leak", a[0], re.I))))
        kept, dropped = ranked[:MAX_SCREENS], ranked[MAX_SCREENS:]
        proj.warnings.append(
            f"{len(acts)} screens found; kept {', '.join(a[0].split('.')[-1] for a in kept)}, "
            f"dropped {', '.join(a[0].split('.')[-1] for a in dropped)}. Use --keep / the workflow's keep box to choose others.")
        acts = kept
    if len(acts) > MAX_SCREENS:
        names = ", ".join(a[0].split(".")[-1] for a in acts)
        raise SystemExit(f"{len(acts)} screens found ({names}). Max is {MAX_SCREENS}. "
                         f"Re-run with --keep {names.split(', ')[0]},{names.split(', ')[1]} (names without 'Activity' also work).")

    src_root = manifest.parent
    for name, launcher in acts:
        short = name.split(".")[-1]
        scr = Screen(name, short, launcher)
        for ext in ("java", "kt"):
            hits = [p for p in root.rglob(f"{short}.{ext}") if "build" not in p.parts]
            if hits:
                scr.source_file = hits[0]
                break
        if scr.source_file:
            code = scr.source_file.read_text(errors="ignore")
            m = re.search(r"setContentView\(\s*(?:\w+\.)?\w*R\.layout\.(\w+)", code)
            if m:
                scr.layout_name = m.group(1)
        if not scr.layout_name:
            scr.layout_name = _layout_from_smali(root, short, res_dir)
        if not scr.layout_name:  # last resort: guess from the class name
            base = re.sub(r"(?<!^)(?=[A-Z])", "_", short).lower()
            stem = base.replace("_activity", "")
            for g in (base, "activity_" + stem, stem):
                if (res_dir / "layout" / f"{g}.xml").exists():
                    scr.layout_name = g
                    break
            else:
                scr.layout_name = base
        f = res_dir / "layout" / f"{scr.layout_name}.xml"
        if f.exists():
            scr.layout_file = f
        else:
            proj.warnings.append(f"{short}: layout '{scr.layout_name}.xml' not found, screen will be empty")
        proj.screens.append(scr)
    return proj

# ===== layout =====
"""Android layout XML -> Sketchware ViewBean JSON dicts.

Type ids follow Sketchware's ViewBean constants as best recalled (unverified).
"""

A = "{http://schemas.android.com/apk/res/android}"

TYPES = {
    "LinearLayout": 0, "RelativeLayout": 1, "HorizontalScrollView": 2, "View": 3,
    "Button": 4, "TextView": 5, "EditText": 6, "ImageView": 7, "WebView": 8,
    "ProgressBar": 9, "ListView": 10, "Spinner": 11, "CheckBox": 12,
    "ScrollView": 13, "Switch": 14, "SwitchCompat": 14, "SeekBar": 15,
    "CalendarView": 16, "FloatingActionButton": 17, "RadioButton": 20,
    "RatingBar": 21, "VideoView": 22, "SearchView": 23, "AutoCompleteTextView": 24,
    "GridView": 26, "AnalogClock": 27, "DatePicker": 28, "TimePicker": 29,
    "TextClock": 30, "MaterialButton": 37, "RecyclerView": 44,
}
FALLBACK = {  # unsupported -> closest supported (reported as warning)
    "ConstraintLayout": 1, "FrameLayout": 1, "CoordinatorLayout": 1, "CardView": 0,
    "AppCompatButton": 4, "AppCompatTextView": 5, "AppCompatEditText": 6,
    "AppCompatImageView": 7, "TextInputEditText": 6, "NestedScrollView": 13,
    "ImageButton": 7, "Toolbar": 0, "AppBarLayout": 0, "TextInputLayout": 0,
}
CONTAINERS = {0, 1, 2, 13}
GRAVITY = {"left": 3, "right": 5, "top": 48, "bottom": 80, "center": 17,
           "center_horizontal": 1, "center_vertical": 16, "start": 3, "end": 5}


def parse_color(v, default=0xFFFFFF):
    if not v or not v.startswith("#"):
        return None
    h = v[1:]
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    if len(h) == 6:
        h = "FF" + h
    if len(h) == 8:
        n = int(h, 16)
        return n - (1 << 32) if n >= (1 << 31) else n
    return None


def parse_dim(v):
    if v is None:
        return 0
    m = re.match(r"(-?[\d.]+)\s*(dp|dip|sp|px)?", v)
    return int(float(m.group(1))) if m else 0


def parse_size(v):
    if v == "match_parent" or v == "fill_parent":
        return -1
    if v == "wrap_content":
        return -2
    return parse_dim(v)


def parse_gravity(v):
    if not v:
        return 0
    n = 0
    for part in v.split("|"):
        n |= GRAVITY.get(part.strip(), 0)
    return n


def _new_bean(vid, vtype, parent, ptype, index):
    return {
        "id": vid, "type": vtype, "parent": parent, "parentType": ptype, "index": index,
        "layout": {"width": -2, "height": -2, "weight": 0, "weightSum": 0, "gravity": 0,
                   "layoutGravity": 0, "orientation": 1, "backgroundColor": 0xFFFFFF,
                   "marginLeft": 0, "marginTop": 0, "marginRight": 0, "marginBottom": 0,
                   "paddingLeft": 0, "paddingTop": 0, "paddingRight": 0, "paddingBottom": 0,
                   "backgroundResource": "NONE", "foregroundColor": 0},
        "text": {"text": "", "textSize": 12, "textColor": 0xFF000000 - (1 << 32),
                 "textType": 0, "hint": "", "hintColor": 0xFF607D8B - (1 << 32),
                 "line": 0, "singleLine": 0, "imeOption": 0, "inputType": 1, "textFont": "default_font"},
        "image": {"resName": "NONE", "rotate": 0, "scaleType": "CENTER"},
        "enabled": 1, "clickable": 1, "checked": 0, "alpha": 1.0, "translationX": 0.0,
        "translationY": 0.0, "scaleX": 1.0, "scaleY": 1.0, "spinnerMode": 1,
        "choiceMode": 0, "convert": "", "inject": "", "customView": "", "preIndex": 0, "preParentType": 0,
        "parentAttributes": {},
        "adSize": "", "adUnitId": "", "firstDayOfWeek": 1, "dividerHeight": 1,
        "pivotX": 0.0, "pivotY": 0.0, "max": 100, "progress": 0, "indeterminate": "false",
        "progressStyle": "?android:progressBarStyle", "cardCornerRadius": 0, "cardElevation": 0,
        "cardPreventCornerOverlap": False, "cardUseCompatPadding": False,
        "layoutMargin": 0, "cardBackgroundColor": 0,
    }


def convert_layout(xml_path, res, warnings, screen_name):
    """Returns (list_of_beans, list_of_clickable_ids)."""
    root = ET.parse(xml_path).getroot()
    counters = defaultdict(int)
    used = set()
    beans, clickables = [], []

    def tag_name(el):
        return el.tag.split(".")[-1]

    def make_id(el, base):
        raw = el.get(A + "id")
        if raw:
            vid = re.sub(r"[^\w]", "", raw.split("/")[-1])
            if vid and vid not in used:
                used.add(vid)
                return vid
        counters[base] += 1
        vid = f"{base}{counters[base]}"
        while vid in used:
            counters[base] += 1
            vid = f"{base}{counters[base]}"
        used.add(vid)
        return vid

    def walk(el, parent, ptype, index):
        t = tag_name(el)
        if t in TYPES:
            vtype = TYPES[t]
        elif t in FALLBACK:
            vtype = FALLBACK[t]
            warnings.append(f"{screen_name}: <{t}> is not a Sketchware widget, approximated")
        else:
            vtype = 0 if len(el) else 3
            warnings.append(f"{screen_name}: unknown <{t}>, approximated")
        base = {0: "linear", 1: "relative", 2: "hscroll", 3: "view", 4: "button", 5: "textview",
                6: "edittext", 7: "imageview", 8: "webview", 9: "progressbar", 10: "listview",
                11: "spinner", 12: "checkbox", 13: "vscroll", 14: "switch1", 15: "seekbar"}.get(vtype, "widget")
        vid = make_id(el, base)
        b = _new_bean(vid, vtype, parent, ptype, index)
        g = lambda name: res.resolve(el.get(A + name))
        L = b["layout"]
        L["width"] = parse_size(g("layout_width"))
        L["height"] = parse_size(g("layout_height"))
        L["weight"] = int(float(g("layout_weight") or 0))
        L["gravity"] = parse_gravity(g("gravity"))
        L["layoutGravity"] = parse_gravity(g("layout_gravity"))
        L["orientation"] = 0 if g("orientation") == "horizontal" else 1
        bg = parse_color(g("background"))
        if bg is not None:
            L["backgroundColor"] = bg
        m = parse_dim(g("layout_margin"))
        p = parse_dim(g("padding"))
        for side, key in (("Left", "marginLeft"), ("Top", "marginTop"),
                          ("Right", "marginRight"), ("Bottom", "marginBottom")):
            L[key] = parse_dim(g(f"layout_margin{side}")) or m
        for side, key in (("Left", "paddingLeft"), ("Top", "paddingTop"),
                          ("Right", "paddingRight"), ("Bottom", "paddingBottom")):
            L[key] = parse_dim(g(f"padding{side}")) or p
        T = b["text"]
        T["text"] = g("text") or ""
        T["hint"] = g("hint") or ""
        T["textSize"] = parse_dim(g("textSize")) or T["textSize"]
        tc = parse_color(g("textColor"))
        if tc is not None:
            T["textColor"] = tc
        hc = parse_color(g("textColorHint"))
        if hc is not None:
            T["hintColor"] = hc
        style = g("textStyle") or ""
        T["textType"] = 2 if "bold" in style and "italic" in style else 1 if "bold" in style else 2 if "italic" in style else 0
        T["singleLine"] = 1 if g("singleLine") == "true" or g("maxLines") == "1" else 0
        T["line"] = int(g("lines") or 0)
        src = g("src") or el.get("{http://schemas.android.com/apk/res-auto}srcCompat")
        if src and src.startswith("@drawable/") or (src and src.startswith("@mipmap/")):
            b["image"]["resName"] = src.split("/")[-1]
        if g("checked") == "true":
            b["checked"] = 1
        if g("enabled") == "false":
            b["enabled"] = 0
        if g("onClick"):
            warnings.append(f"{screen_name}: android:onClick=\"{g('onClick')}\" on {vid} wired as an onClick event")
        if g("onClick") or t in ("Button", "MaterialButton", "AppCompatButton", "ImageButton", "FloatingActionButton"):
            clickables.append((vid, vtype, g("onClick")))
        beans.append(b)
        if vtype in CONTAINERS:
            for i, child in enumerate(el):
                walk(child, vid, vtype, i)
        elif len(el):
            warnings.append(f"{screen_name}: children of <{t}> {vid} dropped (not a container)")

    walk(root, "root", -1, 0)
    return beans, clickables

# ===== logic =====
"""Pull click handlers out of Java sources so they can ride along as raw-source blocks.

Sketchware has no Java->block translator, so handler bodies are carried in
"add source directly" blocks. Kotlin is not converted (reported instead).
"""


def _match_brace(code, open_idx):
    depth, i = 0, open_idx
    while i < len(code):
        c = code[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def extract_handlers(source_file, valid_ids):
    """Returns ({view_id: body}, notes)."""
    notes, handlers = [], {}
    if source_file is None:
        return handlers, ["no source file found, logic left empty"]
    if source_file.suffix == ".kt":
        return handlers, [f"{source_file.name} is Kotlin: logic not converted, see source"]
    code = source_file.read_text(errors="ignore")

    var2id = {}
    for m in re.finditer(r"(\w+)\s*=\s*(?:\(\s*\w+\s*\)\s*)?(?:\w+\.)?findViewById\(\s*(?:\w+\.)?\w*R\.id\.(\w+)\s*\)", code):
        var2id[m.group(1)] = m.group(2)

    def clean(body, own):
        for var, vid in var2id.items():
            if var != vid:
                body = re.sub(rf"\b{re.escape(var)}\b", vid, body)
        return body.strip()

    # anonymous class listener
    for m in re.finditer(r"(\w+)\.setOnClickListener\(", code):
        var = m.group(1)
        vid = var2id.get(var, var)
        if vid not in valid_ids:
            continue
        start = m.end()
        lam = re.match(r"\s*\(?\s*\w*\s*\)?\s*->\s*\{", code[start:])
        if lam:
            ob = start + lam.end() - 1
        else:
            om = re.search(r"void\s+onClick\s*\([^)]*\)\s*\{", code[start:start + 400])
            if not om:
                notes.append(f"could not parse click listener for {vid}")
                continue
            ob = start + om.end() - 1
        cb = _match_brace(code, ob)
        if cb > 0:
            handlers[vid] = clean(code[ob + 1:cb], vid)

    # android:onClick="method" style handlers are matched by method name later
    for m in re.finditer(r"public\s+void\s+(\w+)\s*\(\s*View\s+\w+\s*\)\s*\{", code):
        cb = _match_brace(code, m.end() - 1)
        if cb > 0:
            handlers[f"method:{m.group(1)}"] = clean(code[m.end():cb], m.group(1))
    return handlers, notes

# ===== swb =====
"""Write a Sketchware Pro .swb from converted screens, driven by a layout profile."""



TYPE_NAMES = {4: "Button", 37: "MaterialButton", 7: "ImageView", 5: "TextView", 17: "FloatingActionButton"}
ADD_SOURCE = -10701022


def encrypt(data: bytes, key: str, iv: str) -> bytes:
    p = padding.PKCS7(128).padder()
    padded = p.update(data) + p.finalize()
    enc = Cipher(algorithms.AES(key.encode()), modes.CBC(iv.encode())).encryptor()
    return enc.update(padded) + enc.finalize()


def decrypt(data: bytes, key: str, iv: str) -> bytes:
    dec = Cipher(algorithms.AES(key.encode()), modes.CBC(iv.encode())).decryptor()
    raw = dec.update(data) + dec.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(raw) + u.finalize()


def _screen_key(scr, index):
    """Sketchware file name: launcher is always 'main'."""
    if index == 0:
        return "main"
    base = re.sub(r"Activity$", "", scr.short) or "second"
    return re.sub(r"\W", "", base).lower() or "second"


def _j(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def build(proj, profile, workspace_name=None):
    res = Resources(proj.res_dir)
    warnings = list(proj.warnings)
    drawables = res.drawables()
    used_images = {}

    files_txt, view_txt, logic_txt = ["@activity"], [], []
    for i, scr in enumerate(proj.screens):
        key = _screen_key(scr, i)
        files_txt.append(_j({"fileName": key, "fileType": 0, "keyboardSetting": 0,
                             "options": 1, "orientation": 0, "theme": -1}))
        beans, clicks = ([], [])
        if scr.layout_file:
            beans, clicks = convert_layout(scr.layout_file, res, warnings, scr.short)
        view_txt.append(f"@{key}.xml")
        view_txt += [_j(b) for b in beans]
        view_txt.append("")
        for b in beans:
            r = b["image"]["resName"]
            if r != "NONE":
                if r in drawables:
                    used_images[r] = drawables[r]
                else:
                    warnings.append(f"{scr.short}: drawable '{r}' is not a bitmap, image unset")
                    b["image"]["resName"] = "NONE"

        ids = {b["id"] for b in beans}
        types = {b["id"]: b["type"] for b in beans}
        handlers, notes = extract_handlers(scr.source_file, ids)
        warnings += [f"{scr.short}: {n}" for n in notes]
        events, bodies = [], []
        for vid, vtype, method in clicks:
            body = handlers.get(vid) or (handlers.get(f"method:{method}") if method else None)
            if body is None:
                continue
            events.append(_j({"eventName": "onClick", "eventType": 1, "targetId": vid,
                              "targetType": types.get(vid, vtype)}))
            bodies.append((vid, body))
        for vid, body in handlers.items():  # listeners on non-button views
            if not vid.startswith("method:") and vid not in {b for b, _ in bodies} and vid in ids:
                events.append(_j({"eventName": "onClick", "eventType": 1, "targetId": vid,
                                  "targetType": types[vid]}))
                bodies.append((vid, body))
        logic_txt += [f"@{key}.java_var", "", f"@{key}.java_components", "", f"@{key}.java_events"]
        logic_txt += events + [""]
        for vid, body in bodies:
            logic_txt.append(f"@{key}.java_{vid}_onClick")
            logic_txt.append(_j({"color": ADD_SOURCE, "id": "1", "nextBlock": -1,
                                 "opCode": "addSourceDirectly", "parameters": [body],
                                 "spec": "%s", "subStack1": -1, "subStack2": -1,
                                 "type": " ", "typeName": ""}))
            logic_txt.append("")

    stamp = time.strftime("%Y%m%d%H%M%S")
    name = workspace_name or re.sub(r"\W", "", proj.package.split(".")[-1]) or "MyApp"
    app_label = res.resolve(proj.app_name) or name
    project = {
        "sc_id": "601", "my_ws_name": name, "my_app_name": app_label,
        "my_sc_pkg_name": proj.package, "my_sc_reg_dt": stamp,
        "sc_ver_code": proj.version_code, "sc_ver_name": proj.version_name,
        "sketchware_ver": 150, "custom_icon": False, "isIconAdaptive": False,
        "color_accent": -49023, "color_primary": -14575885, "color_primary_dark": -15035278,
        "color_control_highlight": 536870912, "color_control_normal": -14575885,
    }
    img_lines = ["@images"] + [_j({"resFullName": p.name, "resName": n, "resType": 1})
                                for n, p in used_images.items()]
    resource_txt = "\n".join(img_lines + ["", "@sounds", "", "@fonts", ""])
    library_txt = "\n".join(
        f"@{lib}\n" + _j({"adUnits": [], "appId": "", "configurations": {}, "data": "", "libType": n,
                           "reserved1": "", "reserved2": "", "reserved3": "", "testDevices": [], "useYn": "N"})
        for n, lib in enumerate(("firebaseDB", "compat", "admob", "googleMap"))) + "\n"

    data = {
        "project": _j(project),
        "file": "\n".join(files_txt) + "\n@customview\n",
        "view": "\n".join(view_txt),
        "logic": "\n".join(logic_txt),
        "resource": resource_txt,
        "library": library_txt,
    }

    zbuf = BytesIO()
    enc = profile.get("encrypt_data", True)

    def blob(txt):
        raw = txt.encode("utf-8")
        return encrypt(raw, profile["key"], profile["iv"]) if enc else raw

    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        # layout copied from a real Sketchware Pro backup
        z.writestr("data/project_config", '{"enable_viewbinding":"true","xml_command":"true"}')
        for fname in ("file", "view", "logic", "resource", "library"):
            z.writestr("data/" + fname, blob(data[fname]))
        z.writestr("data/custom_blocks", "[]")
        for d in ("fonts", "sounds", "images"):
            z.writestr(f"resources/{d}/.nomedia", b"")
        z.writestr("resources/icons/icon.png", b"")
        for n, p in used_images.items():
            z.write(p, "resources/images/" + p.name)
        z.writestr("project", blob(data["project"]))
    out = bytes.fromhex(profile.get("header_hex", "")) + zbuf.getvalue()
    return out, warnings, data


BUILTIN_PROFILE = {
    "header_hex": "",
    "data_prefix": "data/",
    "encrypt_data": True,
    "key": "sketchwaresecure",
    "iv": "sketchwaresecure",
    "image_dir": "resources/images/",
    "sound_dir": "resources/sounds/",
    "font_dir": "resources/fonts/",
    "data_files": [
        "project",
        "file",
        "view",
        "logic",
        "resource",
        "library"
    ]
}


def load_profile(path):
    if path in (None, "", "builtin") or not Path(path).exists():
        return dict(BUILTIN_PROFILE)
    p = json.loads(Path(path).read_text())
    return {k: v for k, v in p.items() if not k.startswith("_")}

# ===== inspect_swb =====
"""Inspect a REAL .swb and derive a profile from it."""


DATA_NAMES = ["project", "file", "view", "logic", "resource", "library"]


def _open(path):
    raw = open(path, "rb").read()
    off = raw.find(b"PK\x03\x04")
    if off < 0:
        raise SystemExit("No zip signature found inside this file; it is not a plain zip container. "
                         "Send the first 64 bytes (hex) so the container can be identified.")
    return raw[:off], zipfile.ZipFile(BytesIO(raw[off:]))


def inspect(path, key="sketchwaresecure", iv="sketchwaresecure"):
    header, z = _open(path)
    lines = [f"header bytes before zip: {len(header)} ({header.hex() or '-'})"]
    for info in z.infolist():
        lines.append(f"{info.file_size:>9}  {info.filename}")
    for info in z.infolist():
        base = info.filename.rsplit("/", 1)[-1]
        if base in DATA_NAMES:
            blob = z.read(info)
            try:
                txt = decrypt(blob, key, iv).decode("utf-8", "replace")
                state = "decrypted"
            except Exception:
                txt, state = blob.decode("utf-8", "replace"), "plain/unknown"
            lines += ["", f"--- {info.filename} ({state}) ---", txt[:600]]
    return "\n".join(lines)


def make_profile(path, key="sketchwaresecure", iv="sketchwaresecure"):
    header, z = _open(path)
    names = z.namelist()
    prefix, present = "", []
    for n in names:
        base = n.rsplit("/", 1)[-1]
        if base in DATA_NAMES and n.startswith("data/"):
            present.append(base)
            prefix = "data/"
        elif n == "project":
            present.append("project")
    if not present:
        raise SystemExit("No project/file/view/logic/resource/library entries found; run `swbrev inspect` and share the listing.")
    encrypted = True
    sample = next(n for n in names if n.endswith("logic") or n.endswith("view"))
    try:
        decrypt(z.read(sample), key, iv)
    except Exception:
        encrypted = False
    def dir_for(exts, default):
        for n in names:
            if n.lower().endswith(exts) and "/" in n:
                return n.rsplit("/", 1)[0] + "/"
        return default
    return {"header_hex": header.hex(), "data_prefix": prefix, "encrypt_data": encrypted,
            "key": key, "iv": iv, "image_dir": "resources/images/",
            "sound_dir": "resources/sounds/", "font_dir": "resources/fonts/", "data_files": present}

# ===== cli =====


DEFAULT_PROFILE = "builtin"


def _materialize(src: Path, tmp: Path) -> Path:
    if src.is_dir():
        return src
    if src.suffix == ".zip":
        with zipfile.ZipFile(src) as z:
            z.extractall(tmp)
        return tmp
    if src.suffix == ".apk":
        if not shutil.which("apktool"):
            raise SystemExit("APK input needs apktool on PATH (the GitHub workflow installs it).")
        out = tmp / "apk"
        subprocess.run(["apktool", "d", "-f", "-o", str(out), str(src)], check=True)
        return out
    raise SystemExit("Input must be a project folder, .zip, or .apk")


def cmd_convert(a):
    with tempfile.TemporaryDirectory() as t:
        root = _materialize(Path(a.source), Path(t))
        proj = scan(root, a.keep.split(",") if a.keep else None)
        profile = load_profile(a.profile)
        blob, warnings, data = build(proj, profile, a.name)
        out = Path(a.output or f"{proj.package.split('.')[-1]}.swb")
        out.write_bytes(blob)
        report = out.with_suffix(".report.md")
        lines = [f"# Conversion report: {out.name}", "",
                 f"Package: `{proj.package}`", f"Screens: {', '.join(s.short for s in proj.screens)}", "",
                 "## Warnings"] + ([f"- {w}" for w in warnings] or ["- none"])
        if a.dump:
            lines += ["", "## Plain-text data files"] + [f"### {k}\n```\n{v}\n```" for k, v in data.items()]
        report.write_text("\n".join(lines) + "\n")
        print(f"wrote {out} ({len(blob)} bytes) and {report.name}; {len(warnings)} warning(s)")


def cmd_scan(a):
    with tempfile.TemporaryDirectory() as t:
        proj = scan(_materialize(Path(a.source), Path(t)), a.keep.split(",") if a.keep else None)
        for s in proj.screens:
            print(f"{'*' if s.launcher else ' '} {s.short:<24} layout={s.layout_name} src={s.source_file and s.source_file.name}")


def cmd_inspect(a):
    print(inspect(a.swb))


def cmd_profile(a):
    prof = make_profile(a.swb)
    Path(a.output).write_text(json.dumps(prof, indent=2) + "\n")
    print(f"wrote {a.output}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="swbrev", description="Android project (max 2 screens) -> Sketchware Pro .swb")
    p.add_argument("--version", action="version", version="0.1.0")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("convert"); c.add_argument("source"); c.add_argument("-o", "--output")
    c.add_argument("--profile", default=str(DEFAULT_PROFILE)); c.add_argument("--keep", help="Activities to keep, e.g. Main,Settings")
    c.add_argument("--name", help="Sketchware project name"); c.add_argument("--dump", action="store_true", help="include decrypted data files in report")
    c.set_defaults(fn=cmd_convert)
    s = sub.add_parser("scan"); s.add_argument("source"); s.add_argument("--keep"); s.set_defaults(fn=cmd_scan)
    i = sub.add_parser("inspect"); i.add_argument("swb"); i.set_defaults(fn=cmd_inspect)
    pr = sub.add_parser("profile"); pr.add_argument("swb"); pr.add_argument("-o", "--output", default="profiles/mine.json"); pr.set_defaults(fn=cmd_profile)
    st = sub.add_parser("selftest"); st.set_defaults(fn=cmd_selftest)
    a = p.parse_args(argv)
    a.fn(a)




# ===== selftest =====
SELF_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app" android:versionCode="3" android:versionName="1.2">
<application android:label="@string/app_name">
<activity android:name=".MainActivity"><intent-filter><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
<activity android:name=".SecondActivity"/></application></manifest>"""
SELF_MAIN = """<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent" android:orientation="vertical" android:padding="16dp">
<TextView android:id="@+id/title" android:layout_width="wrap_content" android:layout_height="wrap_content" android:text="@string/hello" android:textStyle="bold"/>
<EditText android:id="@+id/input" android:layout_width="match_parent" android:layout_height="wrap_content" android:hint="Type"/>
<Button android:id="@+id/btnGo" android:layout_width="match_parent" android:layout_height="wrap_content" android:text="Go"/>
<androidx.constraintlayout.widget.ConstraintLayout android:layout_width="match_parent" android:layout_height="40dp"/></LinearLayout>"""
SELF_SECOND = """<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:layout_width="match_parent" android:layout_height="match_parent"><TextView android:id="@+id/result" android:layout_width="wrap_content" android:layout_height="wrap_content" android:text="Result"/></LinearLayout>"""
SELF_JAVA = """package com.demo.app;
public class MainActivity extends Activity {
  private EditText etInput; private Button go;
  protected void onCreate(Bundle b) { setContentView(R.layout.activity_main);
    etInput = findViewById(R.id.input); go = (Button) findViewById(R.id.btnGo);
    go.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
      if (etInput.getText().toString().isEmpty()) { etInput.setError("empty"); return; }
      startActivity(new Intent(MainActivity.this, SecondActivity.class)); } });
  } }"""


def cmd_selftest(a):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        m = t / "app/src/main"
        (m / "res/layout").mkdir(parents=True); (m / "res/values").mkdir(parents=True)
        (m / "java/com/demo/app").mkdir(parents=True)
        (m / "AndroidManifest.xml").write_text(SELF_MANIFEST)
        (m / "res/values/strings.xml").write_text('<resources><string name="app_name">Demo</string><string name="hello">Hello there</string></resources>')
        (m / "res/layout/activity_main.xml").write_text(SELF_MAIN)
        (m / "res/layout/activity_second.xml").write_text(SELF_SECOND)
        (m / "java/com/demo/app/MainActivity.java").write_text(SELF_JAVA)
        proj = scan(t)
        assert [s.short for s in proj.screens] == ["MainActivity", "SecondActivity"]
        prof = load_profile(None)
        blob, warnings, data = build(proj, prof)
        z = zipfile.ZipFile(BytesIO(blob))
        view = decrypt(z.read("data/view"), prof["key"], prof["iv"]).decode()
        logic = decrypt(z.read("data/logic"), prof["key"], prof["iv"]).decode()
        assert "@main.xml" in view and "@second.xml" in view and "Hello there" in view
        assert "@main.java_btnGo_onClick" in logic and "etInput" not in logic
        assert any("ConstraintLayout" in w for w in warnings)
        assert make_profile_from_bytes(blob)["data_prefix"] == "data/"
        (m / "AndroidManifest.xml").write_text(SELF_MANIFEST.replace("</application>", '<activity android:name=".Third"/></application>'))
        try:
            scan(t, auto=False); raise AssertionError("3 screens should be rejected")
        except SystemExit:
            pass
        assert len(scan(t).screens) == 2
    print("selftest OK")


def make_profile_from_bytes(blob):
    with tempfile.NamedTemporaryFile(suffix=".swb", delete=False) as f:
        f.write(blob)
    return make_profile(f.name)


if __name__ == "__main__":
    main()
