# Draws the CookieLock icon (a cookie with a padlock) at store sizes.
import sys
from PIL import Image, ImageDraw
out = sys.argv[1]
for size in (16, 32, 48, 128):
    S = 512
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.ellipse((24, 24, 488, 488), fill=(201, 138, 74, 255))
    for x, y in ((140, 150), (330, 120), (110, 320), (380, 330)):
        d.ellipse((x, y, x + 46, y + 46), fill=(110, 66, 30, 255))
    d.rounded_rectangle((176, 250, 336, 380), radius=22, fill=(32, 41, 64, 255))
    d.arc((206, 160, 306, 290), start=180, end=360, fill=(32, 41, 64, 255), width=28)
    d.line((206, 225, 206, 252), fill=(32, 41, 64, 255), width=28)
    d.line((306, 225, 306, 252), fill=(32, 41, 64, 255), width=28)
    d.ellipse((240, 290, 272, 322), fill=(240, 240, 240, 255))
    im.resize((size, size), Image.LANCZOS).save(f"{out}/icon{size}.png")
