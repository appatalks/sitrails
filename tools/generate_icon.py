from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

SIZE = 1024
SCALE = SIZE / 512
ASSETS = Path(__file__).resolve().parents[1] / "src/sitrails/assets"


def scaled(points: list[tuple[float, float]]) -> list[tuple[int, int]]:
    return [(round(horizontal * SCALE), round(vertical * SCALE))
            for horizontal, vertical in points]


def curve(control: list[tuple[float, float]]) -> list[tuple[float, float]]:
    result = []
    for step in range(65):
        progress = step / 64
        weights = [(1 - progress) ** 3, 3 * (1 - progress) ** 2 * progress,
                   3 * (1 - progress) * progress ** 2, progress ** 3]
        result.append(tuple(sum(weight * point[axis] for weight, point in zip(
            weights, control, strict=True,
        )) for axis in range(2)))
    return result


def build() -> Image.Image:
    image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    backdrop = Image.new("RGBA", (SIZE, SIZE))
    pixels = backdrop.load()
    for vertical in range(SIZE):
        for horizontal in range(SIZE):
            light = max(0, 1 - math.hypot(
                (horizontal / SCALE - 270) / 380, (vertical / SCALE - 200) / 440,
            ))
            pixels[horizontal, vertical] = (
                round(4 + light * 7), round(13 + light * 26), round(25 + light * 42), 255,
            )
    mask = Image.new("L", (SIZE, SIZE))
    ImageDraw.Draw(mask).rounded_rectangle(
        (16, 16, SIZE - 16, SIZE - 16), radius=150, fill=255,
    )
    image.paste(backdrop, (0, 0), mask)
    draw = ImageDraw.Draw(image)
    for endpoint in (45, 125, 205, 365, 445, 510):
        draw.line(scaled([(270, 218), (endpoint, 490)]), fill="#12405c", width=2)
    for height in (260, 310, 375, 458):
        draw.line(scaled([(30, height), (482, height)]), fill="#12394e", width=2)

    buildings = [(70, 183, 105), (109, 145, 148), (152, 165, 186),
                 (192, 115, 234), (243, 82, 286), (295, 137, 332),
                 (340, 108, 376), (385, 156, 414), (424, 179, 448)]
    for left, top, right in buildings:
        draw.rectangle(scaled([(left, top), (right, 227)]), fill="#153b54")
        draw.line(scaled([(left, 227), (left, top), (right, top), (right, 227)]),
                  fill="#63d8ed", width=round(3 * SCALE))
        for window_height in range(top + 12, 213, 17):
            for window_left in range(left + 8, right - 4, 12):
                color = "#ffba72" if (window_height + window_left) % 5 == 0 else "#5aaac3"
                draw.rectangle(scaled([(window_left, window_height),
                                       (window_left + 3, window_height + 5)]), fill=color)
    draw.line(scaled([(264, 82), (264, 55)]), fill="#83edff", width=round(3 * SCALE))
    draw.line(scaled([(192, 115), (213, 101), (234, 115)]),
              fill="#63d8ed", width=round(3 * SCALE))
    draw.line(scaled([(61, 228), (452, 228)]), fill="#247e98", width=round(2 * SCALE))

    road = curve([(305, 511), (75, 447), (109, 355), (270, 293)])
    road += curve([(270, 293), (398, 241), (299, 223), (264, 216)])[1:]
    offsets = []
    for index in range(len(road)):
        previous = road[max(0, index - 1)]
        following = road[min(len(road) - 1, index + 1)]
        delta = (following[0] - previous[0], following[1] - previous[1])
        length = math.hypot(*delta)
        width = 78 * (1 - index / (len(road) - 1)) ** 1.5 + 7
        offsets.append((-delta[1] / length * width, delta[0] / length * width))

    def lane(fraction: float) -> list[tuple[int, int]]:
        return scaled([(point[0] + offset[0] * fraction, point[1] + offset[1] * fraction)
                       for point, offset in zip(road, offsets, strict=True)])

    draw.polygon(lane(1) + list(reversed(lane(-1))), fill="#062033")
    glow = Image.new("RGBA", image.size)
    glow_draw = ImageDraw.Draw(glow)
    for fraction in (-1, -0.5, 0.5, 1):
        glow_draw.line(lane(fraction), fill="#00bfee", width=round(9 * SCALE), joint="curve")
    image = Image.alpha_composite(image, glow.filter(ImageFilter.GaussianBlur(8 * SCALE)))
    draw = ImageDraw.Draw(image)
    for fraction in (-1, 1):
        draw.line(lane(fraction), fill="#70f4ff", width=round(4 * SCALE), joint="curve")
    for fraction in (-0.5, 0.5):
        draw.line(lane(fraction), fill="#19aedf", width=round(3 * SCALE), joint="curve")
    for start in range(5, len(road) - 4, 12):
        draw.line(lane(0)[start:start + 6], fill="#ffbc75",
                  width=round(3 * SCALE), joint="curve")
    image.putalpha(mask)
    return image


if __name__ == "__main__":
    artwork = build()
    artwork.resize((256, 256), Image.Resampling.LANCZOS).save(ASSETS / "sitrails.png")
    artwork.save(ASSETS / "sitrails.ico", sizes=[
        (size, size) for size in (16, 24, 32, 48, 64, 128, 256)
    ])
    artwork.save(ASSETS / "sitrails.icns")
    with Image.open(ASSETS / "sitrails.ico") as icon:
        assert {(16, 16), (32, 32), (256, 256)} <= icon.ico.sizes()
    print("Generated road-to-skyline PNG, ICO, and ICNS icons.")