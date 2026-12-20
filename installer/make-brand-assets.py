# Generates LazyWolf installer brand images (wizard panel, small mark, setup icon).
# Usage: python installer/make-brand-assets.py
import os
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "assets")
os.makedirs(OUT, exist_ok=True)

INK = (0x17, 0x17, 0x1A)
INK_SOFT = (0x26, 0x26, 0x2B)
ORANGE = (0xF6, 0x82, 0x1F)
WHITE = (255, 255, 255)
MUTED = (0xA1, 0xA1, 0xAA)

SS = 4  # supersampling


def wolf_paths():
    head = [(22, 22), (38, 34), (48, 31), (58, 34), (74, 22), (71, 58), (48, 76), (25, 58)]
    eye_l = [(34, 48), (44, 52), (37, 55)]
    eye_r = [(62, 48), (52, 52), (59, 55)]
    nose = [(43, 61), (53, 61), (48, 66)]
    return head, [eye_l, eye_r, nose]


def draw_mark(img, x, y, size, tile=ORANGE, wolf=WHITE, eyes=None, radius_ratio=0.23):
    """Draw the console brand mark: rounded tile with the wolf head."""
    eyes = eyes or tile
    layer = Image.new("RGBA", (size * SS, size * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    s = size * SS
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=int(s * radius_ratio), fill=tile + (255,))
    # wolf occupies the tile with padding like the console (4px of 38px)
    pad = s * 0.10
    inner = s - 2 * pad
    k = inner / 96.0
    head, cuts = wolf_paths()
    d.polygon([(pad + px * k, pad + py * k) for px, py in head], fill=wolf + (255,))
    for poly in cuts:
        d.polygon([(pad + px * k, pad + py * k) for px, py in poly], fill=eyes + (255,))
    layer = layer.resize((size, size), Image.LANCZOS)
    img.alpha_composite(layer, (int(x), int(y)))


def font(name, size):
    for p in (name, os.path.join(os.environ.get("WINDIR", "C:/Windows"), "Fonts", name)):
        try:
            return ImageFont.truetype(p, size)
        except OSError:
            pass
    return ImageFont.load_default()


def wizard_panel():
    W, H = 534, 1022
    img = Image.new("RGBA", (W * 2, H * 2), INK + (255,))
    d = ImageDraw.Draw(img)
    w2, h2 = W * 2, H * 2
    # subtle vertical gradient
    for yy in range(h2):
        t = yy / h2
        c = tuple(int(INK[i] + (INK_SOFT[i] - INK[i]) * (1 - t) * 0.9) for i in range(3))
        d.line([(0, yy), (w2, yy)], fill=c + (255,))
    # faint oversized wolf silhouette in the lower part, tone on tone
    ghost = Image.new("RGBA", (w2, h2), (0, 0, 0, 0))
    gd = ImageDraw.Draw(ghost)
    k = w2 * 1.25 / 96.0
    ox = -w2 * 0.12
    oy = h2 - 96 * k * 0.78
    head, cuts = wolf_paths()
    gd.polygon([(ox + px * k, oy + py * k) for px, py in head], fill=(255, 255, 255, 9))
    img.alpha_composite(ghost)

    mark = int(w2 * 0.46)
    mx = (w2 - mark) // 2
    my = int(h2 * 0.27)
    draw_mark(img, mx, my, mark)

    d = ImageDraw.Draw(img)
    f_cn = font("msyhbd.ttc", int(w2 * 0.15))
    f_en = font("seguisb.ttf", int(w2 * 0.062))
    t1 = "懒狼"
    b = d.textbbox((0, 0), t1, font=f_cn)
    ty = my + mark + int(h2 * 0.045)
    d.text(((w2 - (b[2] - b[0])) / 2 - b[0], ty), t1, font=f_cn, fill=WHITE + (255,))
    t2 = "L A Z Y W O L F"
    b2 = d.textbbox((0, 0), t2, font=f_en)
    d.text(((w2 - (b2[2] - b2[0])) / 2 - b2[0], ty + (b[3] - b[1]) + int(h2 * 0.035)), t2, font=f_en, fill=MUTED + (255,))
    # thin orange accent under the wordmark
    lw = int(w2 * 0.12)
    ly = ty + (b[3] - b[1]) + int(h2 * 0.035) + (b2[3] - b2[1]) + int(h2 * 0.03)
    d.rounded_rectangle([(w2 - lw) / 2, ly, (w2 + lw) / 2, ly + int(h2 * 0.004)], radius=4, fill=ORANGE + (255,))

    img = img.resize((W, H), Image.LANCZOS).convert("RGB")
    img.save(os.path.join(OUT, "wizard-panel.png"))


def small_mark():
    S = 232
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw_mark(img, 0, 0, S)
    img.save(os.path.join(OUT, "wizard-small.png"))


def icon():
    S = 256
    img = Image.new("RGBA", (S * 2, S * 2), (0, 0, 0, 0))
    draw_mark(img, 0, 0, S * 2)
    img = img.resize((S, S), Image.LANCZOS)
    img.save(os.path.join(OUT, "lazywolf.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    img.save(os.path.join(OUT, "icon-preview.png"))


if __name__ == "__main__":
    wizard_panel()
    small_mark()
    icon()
    print("written to", OUT)
