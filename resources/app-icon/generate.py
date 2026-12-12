#!/usr/bin/env python3
"""Generate and check the alternate app icons offered in Settings, the macOS
icon set and the Microsoft Store package logos.

Every variant is the master icon with its own colors; the default night icon
is the master itself and has no variant files, but its own outputs are
generated too. Rasters of 32 px or smaller use postexia-small.svg. Outputs:

- resources/app-icon/variants: masked SVGs, the window, tray and 512 px PNGs
  used on the desktop, 512 px renderings for the macOS Dock, and the icons the
  Windows executable embeds for its shortcuts and taskbar pins;
- resources/app-icon: the night icon's nonmasked SVG, window, tray, 512 and
  1024 px PNGs, and postexia.ico (also copied to platform/windows);
- resources/app-icon/postexia.iconset: the master icon at every size of
  the macOS .icns;
- platform/ios/Assets.xcassets/AppIcon<Name>.appiconset: opaque 1024 px
  alternate icons, and the default AppIcon.appiconset's sizes;
- platform/ohos media icons;
- platform/android/.../res: adaptive launcher icons for the launcher aliases;
- platform/windows/msix/Assets: the master icon's logos for the Store package;
- fastlane/metadata/android/en-US/images/icon.png: the Google Play listing's
  512 px icon, full bleed because Play rounds its corners.

Rasterizing needs the resvg command-line tool (`cargo install resvg`); --check
only reads files, and also checks that the Android manifest and the iOS
project declare every icon.
"""

import argparse
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
VARIANTS_DIR = ROOT / "variants"
IOS_ASSETS = PROJECT / "platform/ios/Assets.xcassets"
IOS_PROJECT = PROJECT / "platform/ios/project.yml"
ANDROID_MAIN = PROJECT / "platform/android/gradle/app/src/main"
ANDROID_RES = ANDROID_MAIN / "res"
WINDOWS_ASSETS = PROJECT / "platform/windows/msix/Assets"
WINDOWS_ICON = PROJECT / "platform/windows/postexia.ico"
OHOS_ICONS = [PROJECT / "platform/ohos/shell/AppScope/resources/base/media/app_icon.png",
              PROJECT / "platform/ohos/shell/entry/src/main/resources/base/media/app_icon.png"]
PLAY_ICON = PROJECT / "fastlane/metadata/android/en-US/images/icon.png"

# Every icon is the master art in three colors: the background gradient (bottom
# stop to top stop, like the master's), the speech bubble, which also draws the
# envelope flap's lines, and the glyph, the padlock's shackle and envelope.
# The night icon is the master itself and is not a variant.
COLORS = {
    "night": {"background": ("#15123B", "#211D57"), "bubble": "#FE9CA9", "glyph": "#191643"},
    "light": {"background": ("#FFE4E6", "#FFF1F2"), "bubble": "#191643", "glyph": "#FFE4E6"},
    "coral": {"background": ("#F87189", "#FE9CA9"), "bubble": "#191643", "glyph": "#FE9CA9"},
    "graphite": {"background": ("#121214", "#2E3036"), "bubble": "#FE9CA9", "glyph": "#121214"},
    "blue": {"background": ("#0B3B8C", "#1D5FD1"), "bubble": "#FE9CA9", "glyph": "#0B3B8C"},
    "green": {"background": ("#0B5D3B", "#14965F"), "bubble": "#FE9CA9", "glyph": "#0B5D3B"},
}
ICONS = list(COLORS)
VARIANTS = {name: colors for name, colors in COLORS.items() if name != "night"}
# Rasters of this size or smaller use postexia-small.svg, the master without
# the envelope's flap lines, which would blur.
SMALL_SIZE = 32

# Logical name, pixel size. The window and tray sizes match the master's
# postexia-window.png and postexia-tray.png; 512 px feeds the Dock and
# the Linux icon theme.
RASTERS = (("512", 512), ("window", 256), ("tray", 64))

# The sizes of postexia.ico, the executable's own icon. Each variant's
# icon has the same sizes, as PNG images, which Windows reads at every size.
ICO_SIZES = (256, 128, 64, 48, 32, 24, 16)

# Apple's macOS app icon template (the macOS Sequoia production templates in
# Apple Design Resources) leaves a margin around the rounded square at every
# size of the .icns, with a black drop shadow at 30% opacity in it. Each
# canvas size maps to the rounded square's size and the shadow's offset and
# blur. The Dock and the app switcher show the whole canvas, so an icon
# without the margin looks larger than other apps' icons.
MACOS_GRID = {
    16: (14, None),
    32: (28, (1, 1)),
    64: (52, (1.5, 1)),
    128: (104, (2, 1.5)),
    256: (206, (3, 3)),
    512: (412, (5, 5)),
    1024: (824, (10, 10)),
}
MACOS_SHADOW_OPACITY = 77 / 255
# The template's corners are less round than the master's mask. Along the
# diagonal, the rounded square's edge is this fraction of its size away from
# its corner. Shrinking the master's corners to that keeps their curve and
# matches the template's mask to within half a pixel at 1024 px.
MACOS_CORNER_INSET = 54.06 / 824
MACOS_ICONSET = ROOT / "postexia.iconset"
# The file names iconutil expects, with their canvas sizes.
ICONSET_FILES = {
    "icon_16x16.png": 16,
    "icon_16x16@2x.png": 32,
    "icon_32x32.png": 32,
    "icon_32x32@2x.png": 64,
    "icon_128x128.png": 128,
    "icon_128x128@2x.png": 256,
    "icon_256x256.png": 256,
    "icon_256x256@2x.png": 512,
    "icon_512x512.png": 512,
    "icon_512x512@2x.png": 1024,
}
# macOS 26 keeps the grid but draws the rounded square with the corners of the
# master's mask and a softer shadow, with this offset, blur and opacity at
# 1024 px, measured from the system's own rendering of Apple's icons and this
# one. It shows an icon set at run time as it is, so the Dock icons for
# macOS 26 carry that shape and shadow themselves.
MACOS_26_SHADOW = (8, 15, 64 / 255)
# The size of the icons the app shows in the Dock at run time.
MACOS_DOCK = 512
SVG_START = '<svg width="1024" height="1024" viewBox="0 0 1024 1024" fill="none" xmlns="http://www.w3.org/2000/svg">'
MASK = re.compile(r'(<clipPath id="appleCanvasMask"[^>]*>\s*<path d=")([^"]+)" transform="translate\(([-\d.]+) ([-\d.]+)\)"')



def windows_logos():
    """Store package logo file names, with their pixel size and icon scale.

    These are the sizes Microsoft's app icon guidance lists. Windows uses an
    exact size when it has one and otherwise shrinks the next larger file, so
    every size the taskbar, Start and title bars use at each display scale is
    rendered from the SVG. The altform-unplated (dark theme) and
    altform-lightunplated files stop Windows from drawing a plate behind the
    icon. Start menu tiles keep the icon at half size.
    """
    logos = {}
    for scale in (100, 125, 150, 200, 400):
        for name, base, icon in (("StoreLogo", 50, 1), ("Square44x44Logo", 44, 1), ("Square150x150Logo", 150, 0.5)):
            logos[f"{name}.scale-{scale}.png"] = (int(base * scale / 100 + 0.5), icon)
    for size in (16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256):
        for form in ("", "_altform-unplated", "_altform-lightunplated"):
            logos[f"Square44x44Logo.targetsize-{size}{form}.png"] = (size, 1)
    return logos


MASTER = COLORS["night"]
FULL_BLEED_CLIP = re.compile(r'\s*<clipPath id="appleCanvasMask".*?</clipPath>', re.S)
# The art's coordinates before the master's own transform, the one the Android
# icon scales into its safe zone.
ART_TRANSFORM = (0.7, -124.65, -41.35)
# Android keeps an adaptive icon's content within a 72 dp circle of 108 dp. The
# bubble's tail corner is the art's point farthest from the canvas center, 464
# units away on the 1024 canvas.
ANDROID_RADIUS = 36 / 464
ANDROID_FILE = {"night": ""}


def title(name):
    return name[0].upper() + name[1:]


def replace_once(text, old, new, source):
    if text.count(old) != 1:
        raise ValueError(f"{source} no longer has exactly one {old}")
    return text.replace(old, new)


def recolor(svg, name, source):
    """The art in the colors of icon `name`. The master's colors are replaced
    in one pass, so a variant may reuse another's color."""
    colors = COLORS[name]
    mapping = {
        MASTER["background"][0]: colors["background"][0],
        MASTER["background"][1]: colors["background"][1],
        MASTER["bubble"]: colors["bubble"],
        MASTER["glyph"]: colors["glyph"],
    }
    for old in mapping:
        if old not in svg:
            raise ValueError(f"{source} no longer uses the color {old}")
    return re.sub("|".join(re.escape(old) for old in mapping), lambda match: mapping[match.group(0)], svg)


def full_bleed(svg, source):
    """The art as a full-bleed square, without the macOS canvas mask."""
    svg, clips = FULL_BLEED_CLIP.subn("", svg)
    svg = replace_once(svg, '<g clip-path="url(#appleCanvasMask)">', "<g>", source)
    if clips != 1:
        raise ValueError(f"{source} no longer has one appleCanvasMask clip path")
    return svg


def art(name, small=False, masked=True):
    """The SVG of icon `name`, from the small art for rasters of at most 32 px."""
    source = "postexia-small.svg" if small else "postexia-masked.svg"
    svg = recolor((ROOT / source).read_text(encoding="utf-8"), name, source)
    return svg if masked else full_bleed(svg, source)


def art_source(svg, art_id, source):
    match = re.search(rf'<(?:path|rect) id="{art_id}"[^>]*/>', svg)
    if not match:
        raise ValueError(f"{source} no longer has #{art_id}")
    return match.group(0)


def attribute(element, name, source):
    match = re.search(rf'\s{name}="([^"]*)"', element)
    if not match:
        raise ValueError(f"{source} has no {name} on {element[:40]}")
    return match.group(1)


def number(value):
    return f"{value:.4f}".rstrip("0").rstrip(".")


def android_art():
    """The art's paths in Android's vector syntax, and the group that scales
    the art's own coordinates into the 108 dp adaptive icon's safe zone."""
    source = "postexia-masked.svg"
    svg = (ROOT / source).read_text(encoding="utf-8")
    bubble = attribute(art_source(svg, "bubble", source), "d", source)
    flap = attribute(art_source(svg, "flap", source), "d", source)
    shackle = art_source(svg, "shackle", source)
    envelope = art_source(svg, "envelope", source)
    x, y, width, height, radius = (float(attribute(envelope, key, source))
                                   for key in ("x", "y", "width", "height", "rx"))
    stroke = float(attribute(shackle, "stroke-width", source))
    # The padlock's shackle is a stroked arc: an outline for a fill.
    arc = re.fullmatch(r"M([\d.]+) ([\d.]+)V([\d.]+)A([\d.]+) [\d.]+ 0 0 1 ([\d.]+) [\d.]+V([\d.]+)",
                       attribute(shackle, "d", source))
    if not arc:
        raise ValueError(f"The shackle in {source} is no longer an arch with straight legs")
    left, bottom, top, arch, right, _ = (float(group) for group in arc.groups())
    half = stroke / 2

    def shackle_outline(bottom):
        return (f"M{number(left - half)},{number(bottom)}V{number(top)}"
                f"A{number(arch + half)},{number(arch + half)} 0 0 1 {number(right + half)},{number(top)}"
                f"V{number(bottom)}H{number(right - half)}V{number(top)}"
                f"A{number(arch - half)},{number(arch - half)} 0 0 0 {number(left + half)},{number(top)}"
                f"V{number(bottom)}Z")

    def rounded(rect_x, rect_y, rect_width, rect_height, corner):
        right_x, bottom_y = rect_x + rect_width, rect_y + rect_height
        return (f"M{number(rect_x + corner)},{number(rect_y)}H{number(right_x - corner)}"
                f"A{number(corner)},{number(corner)} 0 0 1 {number(right_x)},{number(rect_y + corner)}"
                f"V{number(bottom_y - corner)}"
                f"A{number(corner)},{number(corner)} 0 0 1 {number(right_x - corner)},{number(bottom_y)}"
                f"H{number(rect_x + corner)}"
                f"A{number(corner)},{number(corner)} 0 0 1 {number(rect_x)},{number(bottom_y - corner)}"
                f"V{number(rect_y + corner)}"
                f"A{number(corner)},{number(corner)} 0 0 1 {number(rect_x + corner)},{number(rect_y)}Z")

    scale, shift_x, shift_y = ART_TRANSFORM
    group = (54 + ANDROID_RADIUS * (shift_x - 512), 54 + ANDROID_RADIUS * (shift_y - 512),
             ANDROID_RADIUS * scale)
    return {
        "bubble": bubble, "flap": flap, "group": group,
        "flap_width": float(attribute(art_source(svg, "flap", source), "stroke-width", source)),
        "shackle": shackle_outline(bottom),
        # The cut-out's shackle stops where the envelope starts, so that the
        # even-odd fill does not close the overlap again.
        "cut_shackle": shackle_outline(y),
        "envelope": rounded(x, y, width, height, radius),
    }


def android_files():
    shapes = android_art()
    translate_x, translate_y, scale = shapes["group"]
    files = {}
    for name, colors in COLORS.items():
        suffix = ANDROID_FILE.get(name, f"_{name}")
        bottom, top = colors["background"]
        files[f"drawable/ic_launcher_background{suffix}.xml"] = f"""<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient
                android:startX="54"
                android:startY="108"
                android:endX="54"
                android:endY="0"
                android:startColor="{bottom}"
                android:endColor="{top}"
                android:type="linear" />
        </aapt:attr>
    </path>
</vector>
"""
        files[f"drawable/ic_launcher_foreground{suffix}.xml"] = f"""<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <!-- The art's own coordinates, scaled into the 72 dp safe zone. -->
    <group
        android:translateX="{number(translate_x)}"
        android:translateY="{number(translate_y)}"
        android:scaleX="{number(scale)}"
        android:scaleY="{number(scale)}">
        <path
            android:fillColor="{colors['bubble']}"
            android:pathData="{shapes['bubble']}" />
        <path
            android:fillColor="{colors['glyph']}"
            android:pathData="{shapes['shackle']}" />
        <path
            android:fillColor="{colors['glyph']}"
            android:pathData="{shapes['envelope']}" />
        <group>
            <clip-path android:pathData="{shapes['envelope']}" />
            <path
                android:pathData="{shapes['flap']}"
                android:strokeColor="{colors['bubble']}"
                android:strokeWidth="{number(shapes['flap_width'])}"
                android:strokeLineCap="round"
                android:strokeLineJoin="round" />
        </group>
    </group>
</vector>
"""
        for directory in ("mipmap-anydpi-v26", "mipmap-anydpi-v33"):
            for shape in ("ic_launcher", "ic_launcher_round"):
                monochrome = ('    <monochrome android:drawable="@drawable/ic_launcher_monochrome" />\n'
                              if directory.endswith("v33") else "")
                files[f"{directory}/{shape}{suffix}.xml"] = (
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
                    f'    <background android:drawable="@drawable/ic_launcher_background{suffix}" />\n'
                    f'    <foreground android:drawable="@drawable/ic_launcher_foreground{suffix}" />\n'
                    f'{monochrome}</adaptive-icon>\n')
    files["drawable/ic_launcher_monochrome.xml"] = f"""<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <!-- The bubble with the padlock cut out of it. -->
    <group
        android:translateX="{number(translate_x)}"
        android:translateY="{number(translate_y)}"
        android:scaleX="{number(scale)}"
        android:scaleY="{number(scale)}">
        <path
            android:fillColor="#000000"
            android:fillType="evenOdd"
            android:pathData="{shapes['bubble']}{shapes['cut_shackle']}{shapes['envelope']}" />
    </group>
</vector>
"""
    return files


IOS_CONTENTS = """{
  "images" : [
    { "filename" : "AppIcon-1024.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" }
  ],
  "info" : {
    "author" : "xcode",
    "version" : 1
  }
}
"""


def png_header(path):
    header = path.read_bytes()[:26]
    if header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise ValueError(f"Not a PNG file: {path}")
    width, height, depth, color = struct.unpack(">IIBB", header[16:26])
    return width, height, depth, color


def write_ico(path, pngs):
    """Write PNG images, largest first, as one .ico file."""
    entries = bytearray()
    images = bytearray()
    offset = 6 + 16 * len(pngs)
    for data in pngs:
        width, height, _, _ = struct.unpack(">IIBB", data[16:26])
        # A size of 0 stands for 256.
        entries += struct.pack("<BBBBHHII", width % 256, height % 256, 0, 0, 1, 32, len(data), offset)
        images += data
        offset += len(data)
    path.write_bytes(struct.pack("<HHH", 0, 1, len(pngs)) + entries + images)


def ico_sizes(path):
    """The sizes of the PNG images in an .ico file, in their order."""
    data = path.read_bytes()
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    if (reserved, kind) != (0, 1):
        raise ValueError(f"Not an icon file: {path}")
    sizes = []
    for index in range(count):
        width, height, _, _, _, _, length, offset = struct.unpack(
            "<BBBBHHII", data[6 + 16 * index:22 + 16 * index])
        if data[offset:offset + 8] != b"\x89PNG\r\n\x1a\n":
            raise ValueError(f"{path} holds an image that is not a PNG")
        if (width or 256) != (height or 256) or len(data) < offset + length:
            raise ValueError(f"{path} has a damaged entry")
        sizes.append(width or 256)
    return tuple(sizes)


def png_chunks(data):
    position = 8
    while position < len(data):
        length, kind = struct.unpack(">I4s", data[position:position + 8])
        yield kind, data[position + 8:position + 8 + length]
        position += 12 + length


def opaque_rgb(path):
    """Rewrite an 8-bit RGBA PNG without its alpha channel. iOS requires
    opaque app icons and the App Store rejects icons with an alpha channel."""
    data = path.read_bytes()
    width, height, depth, color = png_header(path)
    if (depth, color) != (8, 6):
        raise ValueError(f"Expected an 8-bit RGBA PNG: {path}")
    raw = zlib.decompress(b"".join(body for kind, body in png_chunks(data) if kind == b"IDAT"))
    stride = width * 4
    previous = bytearray(stride)
    rows = []
    offset = 0
    for _ in range(height):
        kind = raw[offset]
        line = bytearray(raw[offset + 1:offset + 1 + stride])
        offset += 1 + stride
        for x in range(stride):
            left = line[x - 4] if x >= 4 else 0
            up = previous[x]
            corner = previous[x - 4] if x >= 4 else 0
            if kind == 1:
                line[x] = (line[x] + left) & 255
            elif kind == 2:
                line[x] = (line[x] + up) & 255
            elif kind == 3:
                line[x] = (line[x] + (left + up) // 2) & 255
            elif kind == 4:
                estimate = left + up - corner
                distances = (abs(estimate - left), abs(estimate - up), abs(estimate - corner))
                line[x] = (line[x] + (left if distances[0] <= distances[1] and distances[0] <= distances[2]
                                      else up if distances[1] <= distances[2] else corner)) & 255
        if any(line[x] != 255 for x in range(3, stride, 4)):
            raise ValueError(f"{path} is not opaque")
        rows.append(bytes(line))
        previous = line
    encoded = bytearray()
    above = bytes(width * 3)
    for row in rows:
        rgb = bytes(byte for index, byte in enumerate(row) if index % 4 != 3)
        # The Up filter suits vertical gradients.
        encoded.append(2)
        encoded.extend((value - prior) & 255 for value, prior in zip(rgb, above))
        above = rgb

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    path.write_bytes(b"\x89PNG\r\n\x1a\n"
                     + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
                     + chunk(b"IDAT", zlib.compress(bytes(encoded), 9))
                     + chunk(b"IEND", b""))


def ios_icons():
    """The default iOS icon's file names, from its Contents.json, with their
    pixel sizes."""
    contents = (IOS_ASSETS / "AppIcon.appiconset/Contents.json").read_text(encoding="utf-8")
    sizes = {}
    for file, scale, size in re.findall(
            r'"filename" : "([^"]+)"[^}]*?"scale" : "(\d)x"[^}]*?"size" : "([\d.]+)x', contents):
        sizes[file] = round(float(size) * int(scale))
    if not sizes:
        raise ValueError("AppIcon.appiconset/Contents.json lists no icons")
    return sizes


def ios_path(name):
    return IOS_ASSETS / ("AppIcon.appiconset" if name == "night" else f"AppIcon{title(name)}.appiconset")


def desktop_rasters(name):
    """The window, tray and 512 px PNGs of an icon, by label."""
    if name == "night":
        return {"512": ROOT / "postexia-masked-512.png", "window": ROOT / "postexia-window.png",
                "tray": ROOT / "postexia-tray.png"}
    return {label: VARIANTS_DIR / f"{name}-{label}.png" for label, _ in RASTERS}


def ico_path(name):
    return ROOT / "postexia.ico" if name == "night" else VARIANTS_DIR / f"{name}.ico"


def expected_text():
    files = {VARIANTS_DIR / f"{name}.svg": art(name) for name in VARIANTS}
    files[ROOT / "postexia-nonmasked.svg"] = art("night", masked=False)
    files.update({IOS_ASSETS / f"AppIcon{title(name)}.appiconset/Contents.json": IOS_CONTENTS
                  for name in VARIANTS})
    files.update({ANDROID_RES / relative: text for relative, text in android_files().items()})
    return files


def expected_rasters():
    rasters = {}
    for name in ICONS:
        rasters.update({path: (dict(RASTERS)[label], 6) for label, path in desktop_rasters(name).items()})
    rasters[ROOT / "postexia-masked.png"] = (1024, 6)
    rasters[ROOT / "postexia-nonmasked.png"] = (1024, 2)
    rasters.update({VARIANTS_DIR / f"{name}-macos{suffix}.png": (MACOS_DOCK, 6)
                    for name in VARIANTS for suffix in ("", "-26")})
    rasters.update({MACOS_ICONSET / file: (size, 6) for file, size in ICONSET_FILES.items()})
    rasters.update({IOS_ASSETS / f"AppIcon{title(name)}.appiconset/AppIcon-1024.png": (1024, 2)
                    for name in VARIANTS})
    rasters.update({IOS_ASSETS / "AppIcon.appiconset" / file: (size, 2) for file, size in ios_icons().items()})
    rasters.update({WINDOWS_ASSETS / name: (size, 6) for name, (size, _) in windows_logos().items()})
    rasters[PLAY_ICON] = (512, 6)
    rasters.update({path: (512, 6) for path in OHOS_ICONS})
    return rasters


def expected_icons():
    return [ico_path(name) for name in ICONS]


def macos_mask(path, offset_x, offset_y, source):
    """The master's mask with the corners of Apple's macOS icon template."""
    tokens = re.findall(r"[MCVHZ]|-?(?:\d+\.?\d*|\.\d+)", path)
    segments = []
    command = None
    x = y = 0.0
    position = 0
    while position < len(tokens):
        if tokens[position] in "MCVHZ":
            command = tokens[position]
            position += 1
            if command == "Z":
                segments.append(("Z", []))
                continue
        count = {"M": 2, "C": 6, "V": 1, "H": 1}.get(command)
        if count is None or position + count > len(tokens):
            raise ValueError(f"Unexpected mask path in {source}")
        values = [float(token) for token in tokens[position:position + count]]
        position += count
        if command == "V":
            y = values[0] + offset_y
            segments.append(("L", [(x, y)]))
        elif command == "H":
            x = values[0] + offset_x
            segments.append(("L", [(x, y)]))
        else:
            points = [(values[index] + offset_x, values[index + 1] + offset_y)
                      for index in range(0, count, 2)]
            x, y = points[-1]
            segments.append((command, points))
    # The bottom right corner's point on the diagonal.
    corner = max((points[-1] for _, points in segments if points), key=sum)
    if abs(corner[0] - corner[1]) > 0.01:
        raise ValueError(f"The mask in {source} no longer has a point on the diagonal")
    scale = MACOS_CORNER_INSET * 1024 / (1024 - corner[0])

    def place(value):
        return value * scale if value < 512 else 1024 - (1024 - value) * scale

    return " ".join(command + " ".join(f"{place(px):.3f} {place(py):.3f}" for px, py in points)
                    for command, points in segments)


def macos_svg(svg, canvas, source, macos_26=False):
    """Draw a masked icon on Apple's macOS icon grid at `canvas` pixels, as
    macOS 26 draws it when `macos_26` is set."""
    body, shadow = MACOS_GRID[canvas]
    opacity = MACOS_SHADOW_OPACITY
    mask = MASK.search(svg)
    end = svg.rstrip().rfind("</svg>")
    if not svg.startswith(SVG_START) or not mask or end < 0:
        raise ValueError(f"{source} no longer has the 1024-unit <svg> element and appleCanvasMask clip path")
    drawing = svg[len(SVG_START):end]
    if macos_26:
        offset, blur, opacity = MACOS_26_SHADOW
        shadow = (offset * canvas / 1024, blur * canvas / 1024)
    else:
        path = macos_mask(mask.group(2), float(mask.group(3)), float(mask.group(4)), source)
        drawing = svg[len(SVG_START):mask.start()] + mask.group(1) + path + '"' + svg[mask.end():end]
    margin = (canvas - body) // 2
    group = f'<g transform="translate({margin} {margin}) scale({body / 1024})">{drawing}</g>'
    if shadow:
        offset, blur = shadow
        group = (f'<defs>\n  <filter id="macosShadow" x="0" y="0" width="{canvas}" height="{canvas}" '
                 'filterUnits="userSpaceOnUse">\n'
                 f'    <feDropShadow dx="0" dy="{offset:g}" stdDeviation="{blur:g}" flood-color="#000000" '
                 f'flood-opacity="{opacity:.4f}"/>\n  </filter>\n</defs>\n'
                 f'<g filter="url(#macosShadow)">{group}</g>')
    return (f'<svg width="{canvas}" height="{canvas}" viewBox="0 0 {canvas} {canvas}" fill="none" '
            f'xmlns="http://www.w3.org/2000/svg">\n{group}\n</svg>\n')


def scaled_svg(svg, scale, source):
    """Center the 1024-unit master at `scale` of its canvas."""
    side = round(1024 / scale)
    margin = (side - 1024) // 2
    return replace_once(
        svg, '<svg width="1024" height="1024" viewBox="0 0 1024 1024"',
        f'<svg width="{side}" height="{side}" viewBox="-{margin} -{margin} {side} {side}"', source)


def check_declarations():
    manifest = (ANDROID_MAIN / "AndroidManifest.xml").read_text(encoding="utf-8")
    aliases = re.findall(r'<activity-alias\s+android:name="\.Icon(\w+)"', manifest)
    if aliases != [title(name) for name in ICONS]:
        raise ValueError(f"AndroidManifest.xml declares launcher icons {aliases}, expected {ICONS}")
    project = IOS_PROJECT.read_text(encoding="utf-8")
    declared = re.search(r"ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES: \"([^\"]*)\"", project)
    expected = " ".join(f"AppIcon{title(name)}" for name in VARIANTS)
    if not declared or declared.group(1) != expected:
        raise ValueError(f"project.yml must list the alternate icons as \"{expected}\"")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="Read-only freshness and size checks")
    parser.add_argument("--resvg", default="resvg", help="resvg executable used to rasterize")
    args = parser.parse_args()
    try:
        texts = expected_text()
        rasters = expected_rasters()
        icons = expected_icons()
        for directory in (VARIANTS_DIR, MACOS_ICONSET, WINDOWS_ASSETS):
            unexpected = {path.name for path in directory.glob("*")} - {
                path.name for path in [*texts, *rasters, *icons] if path.parent == directory}
            if unexpected:
                raise ValueError(f"Unexpected files in {directory.relative_to(PROJECT)}: "
                                 + ", ".join(sorted(unexpected)))
        for directory, pattern in ((ANDROID_RES / "drawable", "ic_launcher*"),
                                   (ANDROID_RES / "mipmap-anydpi-v26", "ic_launcher*"),
                                   (ANDROID_RES / "mipmap-anydpi-v33", "ic_launcher*"),
                                   (IOS_ASSETS, "AppIcon*.appiconset"),
                                   (IOS_ASSETS / "AppIcon.appiconset", "*.png")):
            known = {path for path in [*texts, *rasters] if path.parent == directory}
            orphans = {path.name for path in directory.glob(pattern)} - {path.name for path in known} - {
                "AppIcon.appiconset", *(f"AppIcon{title(name)}.appiconset" for name in VARIANTS)}
            if orphans:
                raise ValueError(f"Unexpected files in {directory.relative_to(PROJECT)}: "
                                 + ", ".join(sorted(orphans)))
        stale = [path for path, text in texts.items()
                 if not path.is_file() or path.read_text(encoding="utf-8") != text]
        if args.check:
            check_declarations()
            if stale:
                raise ValueError("Stale icon variants: " + ", ".join(
                    str(path.relative_to(PROJECT)) for path in stale))
            for path, (size, color) in rasters.items():
                if not path.is_file():
                    raise ValueError(f"Missing icon raster: {path.relative_to(PROJECT)}")
                width, height, _, actual = png_header(path)
                if (width, height, actual) != (size, size, color):
                    raise ValueError(f"{path.relative_to(PROJECT)} is {width}x{height} "
                                     f"(color type {actual}), expected {size}x{size} (color type {color})")
            for path in icons:
                if not path.is_file():
                    raise ValueError(f"Missing Windows icon: {path.relative_to(PROJECT)}")
                if ico_sizes(path) != ICO_SIZES:
                    raise ValueError(f"{path.relative_to(PROJECT)} has the sizes {ico_sizes(path)}, "
                                     f"expected {ICO_SIZES}")
            if not WINDOWS_ICON.is_file() or WINDOWS_ICON.read_bytes() != ico_path("night").read_bytes():
                raise ValueError(f"{WINDOWS_ICON.relative_to(PROJECT)} is not a copy of postexia.ico")
            print(f"Checked {len(VARIANTS)} icon variants, the macOS icon set and the store icons: "
                  f"{len(texts)} files, {len(rasters)} rasters and {len(icons)} Windows icons")
            return 0
        for path, text in texts.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

        def rasterize(svg_text, png, size):
            with tempfile.TemporaryDirectory() as directory:
                svg = Path(directory) / "icon.svg"
                svg.write_text(svg_text, encoding="utf-8")
                subprocess.run([args.resvg, "--width", str(size), "--height", str(size), str(svg), str(png)],
                               check=True)

        def render(name, png, size, masked=True):
            rasterize(art(name, size <= SMALL_SIZE, masked), png, size)

        for name in ICONS:
            for label, size in RASTERS:
                render(name, desktop_rasters(name)[label], size)
        render("night", ROOT / "postexia-masked.png", 1024)
        render("night", ROOT / "postexia-nonmasked.png", 1024, masked=False)
        opaque_rgb(ROOT / "postexia-nonmasked.png")
        for path in (PLAY_ICON, *OHOS_ICONS):
            path.parent.mkdir(parents=True, exist_ok=True)
            render("night", path, 512, masked=False)
        for name in VARIANTS:
            png = IOS_ASSETS / f"AppIcon{title(name)}.appiconset/AppIcon-1024.png"
            render(name, png, 1024, masked=False)
            opaque_rgb(png)
        for file, size in ios_icons().items():
            png = IOS_ASSETS / "AppIcon.appiconset" / file
            render("night", png, size, masked=False)
            opaque_rgb(png)
        MACOS_ICONSET.mkdir(exist_ok=True)
        for file, size in ICONSET_FILES.items():
            rasterize(macos_svg(art("night", size <= SMALL_SIZE), size, "postexia-masked.svg"),
                      MACOS_ICONSET / file, size)
        for name in VARIANTS:
            for suffix, macos_26 in (("", False), ("-26", True)):
                rasterize(macos_svg(art(name), MACOS_DOCK, f"{name}.svg", macos_26),
                          VARIANTS_DIR / f"{name}-macos{suffix}.png", MACOS_DOCK)
        WINDOWS_ASSETS.mkdir(parents=True, exist_ok=True)
        for name, (size, scale) in windows_logos().items():
            rasterize(scaled_svg(art("night", size <= SMALL_SIZE), scale, "postexia-masked.svg"),
                      WINDOWS_ASSETS / name, size)
        for name in ICONS:
            with tempfile.TemporaryDirectory() as directory:
                pngs = []
                for size in ICO_SIZES:
                    png = Path(directory) / f"{size}.png"
                    render(name, png, size)
                    pngs.append(png.read_bytes())
            write_ico(ico_path(name), pngs)
        shutil.copyfile(ico_path("night"), WINDOWS_ICON)
        check_declarations()
        print(f"Generated {len(VARIANTS)} icon variants, the macOS icon set and the store icons: "
              f"{len(texts)} files, {len(rasters)} rasters and {len(icons)} Windows icons")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
