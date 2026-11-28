#!/usr/bin/env python3
"""模糊字母图片渲染器（纯 Python 标准库，无任何外部依赖）。

原理：5x7 点阵字模 -> 放大绘制 -> 撒盐噪点 -> 两次盒式模糊 ->
手写 PNG 编码（zlib 压缩，灰度图）。字母身份只存在于像素里，
不以任何文本形式出现在页面 DOM 中；每次渲染用不同随机种子，
同一字母两次渲染的像素并不相同，简单像素比对无法直接配对。
"""
import base64
import random
import struct
import zlib

# 5x7 小写点阵字模：每字母 7 行，每行 5 列，'#' 为笔画
FONT = {
    "a": [".....", ".###.", "....#", ".####", "#...#", "#...#", ".###."],
    "b": ["#....", "#....", "####.", "#...#", "#...#", "#...#", "####."],
    "c": [".....", ".###.", "#...#", "#....", "#....", "#...#", ".###."],
    "d": ["....#", "....#", ".####", "#...#", "#...#", "#...#", ".####"],
    "e": [".....", ".###.", "#...#", "#####", "#....", "#...#", ".###."],
    "f": ["..##.", ".#..#", ".#...", "####.", ".#...", ".#...", ".#..."],
    "g": [".....", ".####", "#...#", "#...#", ".####", "....#", ".###."],
    "h": ["#....", "#....", "####.", "#...#", "#...#", "#...#", "#...#"],
    "i": ["..#..", ".....", ".##..", "..#..", "..#..", "..#..", ".###."],
    "j": ["....#", ".....", "...##", "....#", "....#", "#...#", ".###."],
    "k": ["#....", "#...#", "#..#.", "###..", "#..#.", "#...#", "#...#"],
    "l": [".##..", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."],
    "m": [".....", ".....", "##.#.", "#.#.#", "#.#.#", "#.#.#", "#.#.#"],
    "n": [".....", ".....", "####.", "#...#", "#...#", "#...#", "#...#"],
    "o": [".....", ".###.", "#...#", "#...#", "#...#", "#...#", ".###."],
    "p": [".....", ".....", "####.", "#...#", "#...#", "####.", "#...."],
    "q": [".....", ".....", ".####", "#...#", "#...#", ".####", "....#"],
    "r": [".....", ".....", "#.#.#", "##..#", "#....", "#....", "#...."],
    "s": [".....", ".####", "#....", ".###.", "....#", "#...#", ".###."],
    "t": [".#...", ".#...", "####.", ".#...", ".#...", ".#...", "..##."],
    "u": [".....", ".....", "#...#", "#...#", "#...#", "#...#", ".####"],
    "v": [".....", ".....", "#...#", "#...#", "#...#", ".#.#.", "..#.."],
    "w": [".....", ".....", "#.#.#", "#.#.#", "#.#.#", "#.#.#", ".#.#."],
    "x": [".....", ".....", "#...#", ".#.#.", "..#..", ".#.#.", "#...#"],
    "y": [".....", ".....", "#...#", "#...#", ".####", "....#", ".###."],
    "z": [".....", ".....", "#####", "...#.", "..#..", ".#...", "#####"],
}

SCALE = 12          # 点阵放大倍数
PAD = 10            # 图片边距（像素）
NOISE_RATE = 0.02   # 椒盐噪点比例


def _chunk(typ, data):
    out = struct.pack(">I", len(data)) + typ + data
    out += struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)
    return out


def _png_grayscale(pixels):
    """pixels: 灰度矩阵 list[list[int 0..255]] -> PNG 字节串。"""
    h = len(pixels)
    w = len(pixels[0])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes(row) for row in pixels)
    idat = zlib.compress(raw, 6)
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", idat) + _chunk(b"IEND", b""))


def _box_blur(px):
    """半径 1 的盒式模糊（一次横向一次纵向）。"""
    h = len(px)
    w = len(px[0])
    tmp = [[0] * w for _ in range(h)]
    for y in range(h):
        for x in range(w):
            s = 0
            n = 0
            for dx in (-1, 0, 1):
                xx = x + dx
                if 0 <= xx < w:
                    s += px[y][xx]
                    n += 1
            tmp[y][x] = s // n
    out = [[0] * w for _ in range(h)]
    for y in range(h):
        for x in range(w):
            s = 0
            n = 0
            for dy in (-1, 0, 1):
                yy = y + dy
                if 0 <= yy < h:
                    s += tmp[yy][x]
                    n += 1
            out[y][x] = s // n
    return out


def render_letter_png(ch, seed=None, blur_passes=2, scale_jitter=0):
    """把一个小写字母渲染成模糊带噪的 PNG 字节串。

    seed 不同 -> 噪点/笔画灰度不同，同一字母两次渲染像素不一致。
    blur_passes 越大越模糊；scale_jitter 让字号有轻微随机差异。
    """
    if ch not in FONT:
        raise ValueError(f"unsupported letter: {ch!r}")
    rnd = random.Random(seed if seed is not None else random.randrange(1 << 30))
    scale = SCALE + scale_jitter
    w = 5 * scale + 2 * PAD
    h = 7 * scale + 2 * PAD
    # 浅灰底，带轻微亮度起伏
    px = [[245 + rnd.randint(-6, 6) for _ in range(w)] for _ in range(h)]
    # 笔画：深灰，带灰度抖动
    for r, row in enumerate(FONT[ch]):
        for c, bit in enumerate(row):
            if bit != "#":
                continue
            for dy in range(scale):
                for dx in range(scale):
                    px[PAD + r * scale + dy][PAD + c * scale + dx] = \
                        40 + rnd.randint(-15, 15)
    # 椒盐噪点
    for _ in range(int(w * h * NOISE_RATE)):
        px[rnd.randrange(h)][rnd.randrange(w)] = rnd.choice([15, 250])
    # 两条随机浅灰划痕（干扰边缘检测）
    for _ in range(2):
        y0 = rnd.randrange(h)
        x0 = rnd.randrange(w)
        ln = rnd.randrange(10, 30)
        for i in range(ln):
            xx = x0 + i
            if xx < w:
                px[y0][xx] = rnd.randint(150, 200)
    for _ in range(blur_passes):
        px = _box_blur(px)
    return _png_grayscale(px)


def render_letter_data_uri(ch, seed=None, blur_passes=2, scale_jitter=0):
    raw = render_letter_png(ch, seed=seed, blur_passes=blur_passes,
                            scale_jitter=scale_jitter)
    return "data:image/png;base64," + base64.b64encode(raw).decode()


if __name__ == "__main__":
    import sys
    ch = sys.argv[1] if len(sys.argv) > 1 else "d"
    with open(f"/tmp/letter-{ch}.png", "wb") as f:
        f.write(render_letter_png(ch, seed=42))
    print(f"wrote /tmp/letter-{ch}.png")
