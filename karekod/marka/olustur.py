#!/usr/bin/env python3
"""Karekod DESTEK simge ve logolarını üretir.

Kullanım:
    python3 karekod/marka/olustur.py                 # geçici "K" simgesi
    python3 karekod/marka/olustur.py logo.png         # kare kurumsal logodan

RustDesk simgelerinin yerine geçen tüm dosyaları depo kökünden yazar.
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

KOK = Path(__file__).resolve().parents[2]
ZEMIN = (13, 27, 31, 255)  # KAREKOD ONE koyu zemin
VURGU = (20, 184, 166, 255)  # #14b8a6


def gecici_simge(boyut=1024):
    img = Image.new("RGBA", (boyut, boyut), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = boyut // 5
    d.rounded_rectangle([0, 0, boyut - 1, boyut - 1], radius=r, fill=ZEMIN)
    d.rounded_rectangle(
        [boyut * 0.06, boyut * 0.06, boyut * 0.94, boyut * 0.94],
        radius=int(r * 0.8),
        outline=VURGU,
        width=max(4, boyut // 40),
    )
    font = None
    for aday in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
    ):
        if Path(aday).exists():
            font = ImageFont.truetype(aday, int(boyut * 0.62))
            break
    font = font or ImageFont.load_default()
    d.text((boyut / 2, boyut / 2), "K", fill=VURGU, font=font, anchor="mm")
    return img


def kare(img, boyut):
    return img.resize((boyut, boyut), Image.LANCZOS)


def ico(img, yol, boyutlar=(16, 24, 32, 48, 64, 128, 256)):
    yol.parent.mkdir(parents=True, exist_ok=True)
    kare(img, 256).save(yol, format="ICO", sizes=[(b, b) for b in boyutlar])


def png(img, yol, boyut):
    yol.parent.mkdir(parents=True, exist_ok=True)
    kare(img, boyut).save(yol)


def main():
    if len(sys.argv) > 1:
        kaynak = Image.open(sys.argv[1]).convert("RGBA")
        en = max(kaynak.size)
        tuval = Image.new("RGBA", (en, en), (0, 0, 0, 0))
        tuval.paste(kaynak, ((en - kaynak.width) // 2, (en - kaynak.height) // 2))
        simge = tuval
    else:
        simge = gecici_simge()

    ico(simge, KOK / "res/icon.ico")
    ico(simge, KOK / "res/tray-icon.ico", (16, 24, 32, 48, 64))
    ico(simge, KOK / "flutter/windows/runner/resources/app_icon.ico")
    ico(simge, KOK / "flutter/assets/icon.ico")
    png(simge, KOK / "res/icon.png", 1024)
    png(simge, KOK / "res/mac-icon.png", 1024)
    png(simge, KOK / "res/32x32.png", 32)
    png(simge, KOK / "res/64x64.png", 64)
    png(simge, KOK / "res/128x128.png", 128)
    png(simge, KOK / "res/128x128@2x.png", 256)
    png(simge, KOK / "flutter/assets/icon.png", 512)
    png(simge, KOK / "flutter/assets/logo.png", 512)
    simge_svg = KOK / "flutter/assets/icon.svg"
    simge_svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 26 26">'
        '<rect width="26" height="26" rx="5" fill="#0d1b1f"/>'
        '<rect x="1.5" y="1.5" width="23" height="23" rx="4" fill="none" '
        'stroke="#14b8a6" stroke-width="0.8"/>'
        '<text x="13" y="18.5" font-family="Arial, sans-serif" font-weight="700" '
        'font-size="16" text-anchor="middle" fill="#14b8a6">K</text></svg>\n'
    )
    print("Karekod DESTEK simgeleri yazıldı.")


if __name__ == "__main__":
    main()
