# Pinta una cabeza de zorro de frente en negro y grises, con pelaje de trazos, sin geometría visible.
import math, random
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

random.seed(7)
np.random.seed(7)
S = 2048            # se pinta al doble y se reduce al final
K = S / 1024

def P(x, y): return (x * K, y * K)
def esp(p): return (S - p[0], p[1])

def catmull(puntos, n=24, cerrado=True):
    pts = puntos[:]
    out = []
    m = len(pts)
    rng = range(m) if cerrado else range(m - 1)
    for i in rng:
        p0 = pts[(i - 1) % m] if cerrado or i > 0 else pts[i]
        p1 = pts[i]; p2 = pts[(i + 1) % m]
        p3 = pts[(i + 2) % m] if cerrado or i + 2 < m else p2
        for t in np.linspace(0, 1, n, endpoint=False):
            t2, t3 = t * t, t * t * t
            x = 0.5 * ((2*p1[0]) + (-p0[0]+p2[0])*t + (2*p0[0]-5*p1[0]+4*p2[0]-p3[0])*t2 + (-p0[0]+3*p1[0]-3*p2[0]+p3[0])*t3)
            y = 0.5 * ((2*p1[1]) + (-p0[1]+p2[1])*t + (2*p0[1]-5*p1[1]+4*p2[1]-p3[1])*t2 + (-p0[1]+3*p1[1]-3*p2[1]+p3[1])*t3)
            out.append((x, y))
    return out

def simetrico(izq):
    # izq va de arriba-centro a abajo-centro por la izquierda
    return izq + [esp(p) for p in reversed(izq[1:-1])]

def mascara(poligono, blur=0):
    im = Image.new("L", (S, S), 0)
    ImageDraw.Draw(im).polygon(poligono, fill=255)
    if blur: im = im.filter(ImageFilter.GaussianBlur(blur * K))
    return np.asarray(im, dtype=np.float32) / 255.0

# ---------- formas ----------
izq_cabeza = [P(512,258), P(440,266), P(380,256), P(300,140), P(214,34), P(196,40),
              P(176,170), P(170,330), P(178,430), P(118,505), P(58,592), P(112,620),
              P(92,664), P(168,676), P(206,716), P(300,752), P(420,786), P(490,822), P(512,826)]
cabeza = catmull(simetrico(izq_cabeza), 16)

def oreja(lado):
    pts = [P(214,40), P(288,140), P(352,240), P(330,300), P(250,340), P(196,380), P(184,250), P(196,120)]
    return catmull([lado(p) for p in pts], 16)

def oreja_int(lado):
    pts = [P(220,96), P(276,172), P(326,252), P(300,292), P(246,322), P(212,350), P(204,240), P(208,150)]
    return catmull([lado(p) for p in pts], 16)

def mejilla(lado):
    pts = [P(200,452), P(290,486), P(372,540), P(430,610), P(470,690), P(486,760), P(440,770),
           P(360,744), P(262,716), P(186,690), P(120,650), P(80,600), P(140,520)]
    return catmull([lado(p) for p in pts], 16)

izq_hocico = [P(512,520), P(472,532), P(450,580), P(446,660), P(458,730), P(486,776), P(512,784)]
hocico = catmull(simetrico(izq_hocico), 16)

izq_frente = [P(512,272), P(430,296), P(376,350), P(360,420), P(420,470), P(470,500), P(512,512)]
frente = catmull(simetrico(izq_frente), 16)

def ojo(lado):
    # Casi redondo, como el de un perro, con una inclinación leve hacia fuera
    cx, cy, rx, ry, giro = 384, 466, 56, 42, math.radians(-10)
    pts = []
    for t in np.linspace(0, 2 * math.pi, 64, endpoint=False):
        x, y = rx * math.cos(t), ry * math.sin(t)
        pts.append(P(cx + x * math.cos(giro) - y * math.sin(giro), cy + x * math.sin(giro) + y * math.cos(giro)))
    return [lado(p) for p in pts]

izq_nariz = [P(512,700), P(486,704), P(468,718), P(470,740), P(488,760), P(512,770)]
nariz = catmull(simetrico(izq_nariz), 12)

ident = lambda p: p
m_cab = mascara(cabeza, 2)
m_cab_dura = mascara(cabeza)
m_ore = np.maximum(mascara(oreja(ident), 3), mascara(oreja(esp), 3))
m_orei = np.maximum(mascara(oreja_int(ident), 10), mascara(oreja_int(esp), 10))
m_mej = np.maximum(mascara(mejilla(ident), 22), mascara(mejilla(esp), 22))
m_hoc = mascara(hocico, 18)
m_fre = mascara(frente, 40)
m_ojo = np.maximum(mascara(ojo(ident), 1.5), mascara(ojo(esp), 1.5))
m_nar = mascara(nariz, 1.5)

# ---------- tono base ----------
yy, xx = np.mgrid[0:S, 0:S].astype(np.float32) / K
tono = np.full((S, S), 12.0, np.float32)                 # negro de base
tono = tono * (1 - m_fre) + 32 * m_fre                   # frente gris oscuro
tono = tono * (1 - m_ore) + 8 * m_ore                   # dorso de la oreja casi negro
tono = tono * (1 - m_orei) + 56 * m_orei                 # interior de la oreja
tono = tono * (1 - m_mej) + 72 * m_mej                  # collar de la mejilla, gris
tono = tono * (1 - m_hoc) + 28 * m_hoc                   # dorso del hocico
# luz desde arriba: más claro en pómulos y frente, se oscurece hacia los bordes y abajo
centro = np.exp(-(((xx - 512) / 330) ** 2 + ((yy - 470) / 300) ** 2))
tono = tono * (0.70 + 0.45 * centro)
# la línea oscura del lagrimal, del ojo al hocico
for lado in (1, -1):
    for t in np.linspace(0, 1, 50):
        x = 512 + lado * (70 - 26 * t + 10 * t * t); y = 476 + 150 * t
        tono -= 9 * np.exp(-(((xx - x) / 6) ** 2 + ((yy - y) / 10) ** 2)) * (1 - 0.8 * t)
# volumen del hocico: luz en el puente, sombra a los lados, barbilla algo más clara
puente = np.exp(-(((xx - 512) / 16) ** 2)) * ((yy > 500) & (yy < 715))
tono += 26 * puente * np.clip((yy - 500) / 120, 0, 1)
for lado in (1, -1):
    tono -= 28 * np.exp(-(((xx - (512 + lado * 62)) / 22) ** 2 + ((yy - 640) / 110) ** 2))
tono += 18 * np.exp(-(((xx - 512) / 60) ** 2 + ((yy - 800) / 26) ** 2))
# sombra bajo los ojos y pómulos con algo de luz
for lado in (1, -1):
    tono -= 18 * np.exp(-(((xx - (512 + lado * 130)) / 60) ** 2 + ((yy - 512) / 22) ** 2))
    tono += 16 * np.exp(-(((xx - (512 + lado * 250)) / 90) ** 2 + ((yy - 580) / 70) ** 2))
tono = np.clip(tono, 0, 255)

# ---------- pelaje ----------
def direccion(x, y):
    """Hacia dónde va el pelo en cada punto, en coordenadas de 1024."""
    dx = x - 512
    if y < 330 and abs(dx) > 120:            # orejas: hacia la punta
        punta = 214 if dx < 0 else 1024 - 214
        a = math.atan2(40 - y, punta - x)
    elif y < 470:                             # frente: hacia arriba y algo hacia fuera
        a = math.atan2(-1.0, dx / 260)
    elif abs(dx) < 70 and y < 790:            # hocico: hacia la nariz
        a = math.atan2(1.0, dx / 200)
    else:                                     # mejillas: hacia fuera y hacia abajo
        a = math.atan2(0.55 + (y - 470) / 600, math.copysign(1.0, dx) * 1.0)
    return a + random.gauss(0, 0.18)

pelo = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(pelo)
cab_px = np.asarray(Image.fromarray((m_cab_dura * 255).astype(np.uint8)))
borde = np.asarray(Image.fromarray((m_cab_dura * 255).astype(np.uint8)).filter(ImageFilter.FIND_EDGES)) > 40
ys, xs = np.nonzero(cab_px > 128)
idx = np.random.choice(len(xs), 140000)
for i in idx:
    x, y = xs[i], ys[i]
    base = tono[y, x]
    if m_ojo[y, x] > 0.2 or m_nar[y, x] > 0.2: continue
    a = direccion(x / K, y / K)
    largo = random.uniform(7, 20) * K * (1.4 if m_mej[y, x] > 0.5 else 1.0)
    c = int(np.clip(base + random.gauss(0, 22) + (12 if random.random() < 0.3 else 0), 0, 255))
    alfa = int(random.uniform(90, 200))
    x2 = x + math.cos(a) * largo; y2 = y + math.sin(a) * largo
    curva = random.gauss(0, 0.25)
    xm = (x + x2) / 2 + math.cos(a + 1.57) * largo * curva * 0.3
    ym = (y + y2) / 2 + math.sin(a + 1.57) * largo * curva * 0.3
    w = 2 if random.random() < 0.7 else 3
    d.line([(x, y), (xm, ym), (x2, y2)], fill=(c, c, c, alfa), width=w)

# Sin mechones por fuera: el contorno queda limpio

# ---------- composición ----------
base_rgb = np.stack([tono] * 3, axis=-1)
alfa_base = m_cab * 255
img = Image.fromarray(np.dstack([base_rgb, alfa_base]).astype(np.uint8), "RGBA")
recorte = Image.fromarray((m_cab_dura * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(1.0 * K))
pelo.putalpha(Image.fromarray((np.asarray(pelo.getchannel("A"), np.float32) * np.asarray(recorte, np.float32) / 255).astype(np.uint8)))
img = Image.alpha_composite(img, pelo)

# ojos: almendra negra, iris gris muy oscuro, brillo húmedo
capa = Image.new("RGBA", (S, S), (0, 0, 0, 0))
dc = ImageDraw.Draw(capa)
for lado in (ident, esp):
    dc.line(ojo(lado) + [ojo(lado)[0]], fill=(18, 18, 18, 255), width=int(9 * K))
    dc.polygon(ojo(lado), fill=(6, 6, 6, 255))
    cx, cy = lado(P(390, 468))
    r = 33 * K
    dc.ellipse([cx - r, cy - r * 0.95, cx + r, cy + r * 0.95], fill=(44, 44, 44, 255))
    r2 = 17 * K
    dc.ellipse([cx - r2, cy - r2, cx + r2, cy + r2], fill=(4, 4, 4, 255))
    hx, hy = lado(P(400, 456))
    dc.ellipse([hx - 7 * K, hy - 6 * K, hx + 7 * K, hy + 6 * K], fill=(240, 240, 240, 235))
# nariz: negra, con brillo arriba y orificios
dc.polygon(nariz, fill=(8, 8, 8, 255))
brillo = Image.new("RGBA", (S, S), (0, 0, 0, 0))
ImageDraw.Draw(brillo).ellipse([*P(490, 708), *P(534, 722)], fill=(120, 120, 120, 150))
brillo = brillo.filter(ImageFilter.GaussianBlur(5 * K))
for lado in (ident, esp):
    ox, oy = lado(P(494, 748))
    dc.ellipse([ox - 9 * K, oy - 6 * K, ox + 9 * K, oy + 6 * K], fill=(0, 0, 0, 255))
# boca
# Bajo la nariz solo el surco, corto y discreto, como en un zorro de verdad
dc.line([P(512, 770), P(512, 786)], fill=(4, 4, 4, 200), width=int(3 * K))
capa = capa.filter(ImageFilter.GaussianBlur(1.2 * K))
img = Image.alpha_composite(img, capa)
img = Image.alpha_composite(img, brillo)

# bigotes finos
big = Image.new("RGBA", (S, S), (0, 0, 0, 0))
db = ImageDraw.Draw(big)
for lado in (1, -1):
    for k in range(5):
        x0 = 512 + lado * 52; y0 = 735 + k * 9
        pts = [(x0 + lado * t * 190, y0 + t * (k - 2) * 22 + t * t * 30) for t in np.linspace(0, 1, 12)]
        db.line([P(*p) for p in pts], fill=(150, 150, 150, 110), width=int(1.4 * K))
big.putalpha(Image.fromarray((np.asarray(big.getchannel("A"), np.float32) * np.asarray(recorte, np.float32) / 255).astype(np.uint8)))
img = Image.alpha_composite(img, big)

img = img.filter(ImageFilter.UnsharpMask(radius=2, percent=60, threshold=2))
img = img.resize((1024, 1024), Image.LANCZOS)
img.save("zorro.png")
fondo = Image.new("RGBA", img.size, (236, 238, 240, 255))
Image.alpha_composite(fondo, img).convert("RGB").save("zorro-fondo.png")
print("listo")
