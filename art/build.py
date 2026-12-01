"""Art for agentbox-identity: Snib, the agentbox mascot, in a new "badge" pose, plus the README banner and the social
preview. Stdlib only. Run from the repo root: python3 -I art/build.py

Copied and cut down from agentbox's mascot/poses/build.py and mascot/banner-src/build.py (Apache-2.0, same owner).
The palette, the 32x32 master (src/snib32.json), the wordmark font and the rendering rules are agentbox's, unchanged,
so this art sits next to agentbox's without a seam. tools/px.py and tools/sheet.py are agentbox's copies as is.

Writes: art/snib-badge.json/.png/.svg (512 px), art/banner.png (1280x320), art/social-preview.png (1280x640),
art/review.png (each image on white and GitHub dark, the pose at 1x, 2x, 4x and as a silhouette).

Checks: the badge grid's size, empty border and palette; that the wordmark and tagline cover only the background and
its light shade; that the social preview is opaque; and, for each PNG that tools/px.py renders (badge, banner, social
preview), its size and every pixel, against the palette colour of the pixel's grid cell. It does not check review.png
or snib-badge.svg."""
import json, os, struct, subprocess, sys, zlib

sys.dont_write_bytecode = True
A = os.path.dirname(os.path.abspath(__file__))  # the art/ dir
sys.path.insert(0, f"{A}/tools")  # -I drops the script dir
from sheet import blit, write_png  # noqa: E402

g = json.load(open(f"{A}/src/snib32.json"))
PAL, BASE = g["palette"], g["rows"]


def stamp(rows, x0, y0, art):
    """Paint art onto rows at x0,y0; '_' keeps the pixel underneath."""
    out = [list(r) for r in rows]
    for dy, r in enumerate(art):
        for dx, c in enumerate(r):
            if c != "_":
                out[y0 + dy][x0 + dx] = c
    return ["".join(r) for r in out]


# The badge pose: Snib holds up its task pass, where the guarding pose holds its shield. A gold clip on top, a mint
# photo with a face, two lines of text, and a gold expiry bar running out: the pass is short-lived. Light from the
# top-left, so the right column and the bottom row are in Light shade, as on the thought bubble.
BADGE = ["___ooo___",
         "___ogo___",
         "oooogoooo",
         "ohhhhhhto",
         "ohmmmhhto",
         "ohmomhsto",
         "ohmmmhhto",
         "ohhhhhhto",
         "ohsssssto",
         "ohhhhhhto",
         "ohgggddto",
         "ottttttto",
         "ooooooooo"]
badge = stamp(BASE, 22, 15, BADGE)
assert len(badge) == 32 and all(len(r) == 32 for r in badge)
assert not any(c != "." for c in badge[0] + badge[-1] + "".join(r[0] + r[-1] for r in badge))  # 1px empty border kept
assert all(c in PAL for r in badge for c in r)

# Wordmark font from agentbox's banner (x-height 11, 3px stems, 2px bars), plus i, d and y drawn to match.
WORD = {
    "a": (0, [".######.", "########", ".....###", ".....###", ".#######", "########", "###..###", "###..###", "###..###", "########", ".#######"]),
    "g": (0, [".#######", "########", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "########", ".#######", ".....###", ".....###", "#######.", "######.."]),
    "e": (0, [".######.", "########", "###..###", "###..###", "########", "########", "###.....", "###.....", "###.....", "########", ".#######"]),
    "n": (0, ["#######.", "########", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###"]),
    "t": (-3, [".###...", ".###...", ".###...", "#######", "#######", ".###...", ".###...", ".###...", ".###...", ".###...", ".###...", ".###...", ".######", "..#####"]),
    "b": (-5, ["###.....", "###.....", "###.....", "###.....", "###.....", "#######.", "########", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "########", "#######."]),
    "o": (0, [".######.", "########", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "###..###", "########", ".######."]),
    "x": (0, ["##....##", "###..###", ".######.", "..####..", "...##...", "...##...", "...##...", "..####..", ".######.", "###..###", "##....##"]),
    "i": (-5, ["###", "###", "###", "...", "..."] + ["###"] * 11),
    "d": (-5, [".....###"] * 5 + [".#######", "########"] + ["###..###"] * 7 + ["########", ".#######"]),
    "y": (0, ["###..###"] * 9 + ["########", ".#######", ".....###", ".....###", "#######.", "######.."]),
}
LETTER_GAP = 3
TINY = {
    "A": [".#.", "#.#", "###", "#.#", "#.#"], "C": [".##", "#..", "#..", "#..", ".##"], "D": ["##.", "#.#", "#.#", "#.#", "##."],
    "E": ["###", "#..", "##.", "#..", "###"], "F": ["###", "#..", "##.", "#..", "#.."], "G": [".##", "#..", "#.#", "#.#", ".##"],
    "H": ["#.#", "#.#", "###", "#.#", "#.#"], "I": ["###", ".#.", ".#.", ".#.", "###"], "M": ["#...#", "##.##", "#.#.#", "#...#", "#...#"],
    "N": ["#..#", "##.#", "#.##", "#..#", "#..#"], "O": [".#.", "#.#", "#.#", "#.#", ".#."], "R": ["##.", "#.#", "##.", "#.#", "#.#"],
    "S": [".##", "#..", ".#.", "..#", "##."], "T": ["###", ".#.", ".#.", ".#.", ".#."], " ": [".", ".", ".", ".", "."],
    "K": ["#.#", "#.#", "##.", "#.#", "#.#"], "P": ["##.", "#.#", "##.", "#..", "#.."], "Y": ["#.#", "#.#", ".#.", ".#.", ".#."],
}
N4 = ((1, 0), (-1, 0), (0, 1), (0, -1))


def ring(pix):
    return {(x + dx, y + dy) for x, y in pix for dx, dy in N4} - pix


def fill_holes(pix):
    xs, ys = [x for x, _ in pix], [y for _, y in pix]
    x0, x1, y0, y1 = min(xs) - 1, max(xs) + 1, min(ys) - 1, max(ys) + 1
    outside, todo = set(), [(x0, y0)]
    while todo:
        p = todo.pop()
        if p in outside or p in pix or not (x0 <= p[0] <= x1 and y0 <= p[1] <= y1):
            continue
        outside.add(p)
        todo += [(p[0] + dx, p[1] + dy) for dx, dy in N4]
    return {(x, y) for x in range(x0, x1 + 1) for y in range(y0, y1 + 1)} - outside


def normalise(d):
    x0, y0 = min(x for x, _ in d), min(y for _, y in d)
    return {(x - x0, y - y0): c for (x, y), c in d.items()}


def size(d):
    return max(x for x, _ in d) + 1, max(y for _, y in d) + 1


def wordmark(word, top=0):
    """Purple letters like Snib's body: fill f, lit top edges t, outline o, drop shadow t at (1,1). Raw coordinates,
    so two words stacked with the same top line up."""
    letters, x = [], 0
    for ch in word:
        t, rows = WORD[ch]
        letters.append({(x + i, top + t + j) for j, r in enumerate(rows) for i, c in enumerate(r) if c == "#"})
        x += len(rows[0]) + LETTER_GAP
    body = set().union(*letters)
    solid = set().union(*map(fill_holes, letters))
    edge = ring(solid)
    out = {(x + 1, y + 1): "t" for x, y in solid | edge}
    out.update({p: "o" for p in edge | (solid - body)})
    out.update({(x, y): "t" if (x, y - 1) not in solid else "f" for x, y in body})
    return out


def tiny(s, colours):
    """colours: one palette key per character, so a word can stand out."""
    out, x = {}, 0
    for ch, c in zip(s, colours):
        rows = TINY[ch]
        out.update({(x + i, j): c for j, r in enumerate(rows) for i, ch2 in enumerate(r) if ch2 == "#"})
        x += len(rows[0]) + 1
    return out


def put(cv, d, ox, oy):
    for (x, y), c in d.items():
        assert cv[oy + y][ox + x] in "ht", ("overlap", ox + x, oy + y)
        cv[oy + y][ox + x] = c


ART = [r[3:31] for r in badge[1:31]]  # the badge pose's 28x30 art box


def mascot(cv, x, y):
    for i in range(x + 2, x + 22):
        cv[y + 30][i] = "t"  # ground shadow under the feet
    for j, r in enumerate(ART):
        for i, c in enumerate(r):
            if c != ".":
                cv[y + j][x + i] = c


TAG = "IDENTITY FOR AGENT TASKS"
TAGC = "d" * 8 + "s" * (len(TAG) - 8)  # "IDENTITY" in Deep shade, the rest in Shade
GAP = 8


def banner():
    W, H = 160, 40
    wm = normalise(wordmark("agentbox"))
    ww, wh = size(wm)
    tag = tiny(TAG, TAGC)
    tw, th = size(tag)
    cv = [["h"] * W for _ in range(H)]
    x = (W - (len(ART[0]) + GAP + max(ww, tw))) // 2
    y = (H - 30) // 2
    mascot(cv, x, y)
    by = y + (30 - (wh + 4 + th)) // 2
    put(cv, wm, x + len(ART[0]) + GAP, by)
    put(cv, tag, x + len(ART[0]) + GAP, by + wh + 4)
    for cx, cy in ((0, 0), (1, 0), (0, 1)):  # 2px rounded corners
        for X, Y in ((cx, cy), (W - 1 - cx, cy), (cx, H - 1 - cy), (W - 1 - cx, H - 1 - cy)):
            cv[Y][X] = "."
    return cv


def social():
    """Stacked: agentbox over identity, both full size, and a tagline below."""
    W, H = 160, 80
    both = wordmark("agentbox", 0)
    both.update({p: c for p, c in wordmark("identity", 23).items() if p not in both or c != "t"})
    wm = normalise(both)
    ww, wh = size(wm)
    tag = tiny("ONE SHORT PASS PER TASK", "s" * 23)
    tw, th = size(tag)
    cv = [["h"] * W for _ in range(H)]
    bw = len(ART[0]) + GAP + ww
    top = (H - (wh + 6 + th)) // 2
    x = (W - bw) // 2
    mascot(cv, x, top + (wh - 31) // 2)
    put(cv, wm, x + len(ART[0]) + GAP, top)
    put(cv, tag, (W - tw) // 2, top + wh + 6)
    i = 5  # 1px frame, as on agentbox's social preview
    for X in range(i + 2, W - i - 2):
        cv[i][X] = cv[H - 1 - i][X] = "t"
    for Y in range(i + 2, H - i - 2):
        cv[Y][i] = cv[Y][W - 1 - i] = "t"
    for X, Y in ((i + 1, i + 1), (W - 2 - i, i + 1), (i + 1, H - 2 - i), (W - 2 - i, H - 2 - i)):
        cv[Y][X] = "t"
    return cv


def rgba(v):
    return (0, 0, 0, 0) if v == "transparent" else tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) + (255,)


def read_png(path):  # px.py output only: 8-bit RGBA, filter 0 on every row
    d = open(path, "rb").read()
    w, h, depth, ctype = struct.unpack(">IIBB", d[16:26])
    assert (depth, ctype) == (8, 6), path
    idat, i = b"", 8
    while i < len(d):
        n = struct.unpack(">I", d[i:i + 4])[0]
        if d[i + 4:i + 8] == b"IDAT":
            idat += d[i + 8:i + 8 + n]
        i += 12 + n
    raw, st = zlib.decompress(idat), 4 * w + 1
    assert len(raw) == h * st, path
    return w, h, [raw[y * st:(y + 1) * st] for y in range(h)]  # each row, its filter byte first


def render(name, rows, scale, want, keep_svg=False):
    path = f"{A}/{name}.json"
    json.dump({"palette": PAL, "rows": rows}, open(path, "w"), indent=0)
    subprocess.run([sys.executable, "-I", f"{A}/tools/px.py", path, f"{A}/{name}", "--scale", str(scale)], check=True)
    if not keep_svg:
        os.remove(f"{A}/{name}.svg")
    w, h, got = read_png(f"{A}/{name}.png")
    assert (w, h) == want, (name, w, h)
    for y, line in enumerate(got):  # pixel-exact: filter 0, then every pixel in its grid cell's palette colour
        assert line == b"\0" + b"".join(bytes(rgba(PAL[c])) * scale for c in rows[y // scale]), (name, y)


def review(banner_rows, social_rows):
    """The pose at 1x, 2x, 4x on white, GitHub dark and as a silhouette; then the banner and social at 4x on both."""
    P = {k: None if v == "transparent" else tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) for k, v in PAL.items()}
    SIL = {k: None if v is None else (0, 0, 0) for k, v in P.items()}
    W = 4 + 2 * (640 + 8)
    H = 140 + 160 + 8 + 320 + 8
    px = [(255, 255, 255)] * (W * H)
    for y in range(H):
        for x in range(W // 2, W):
            px[y * W + x] = (13, 17, 23)
    for half in (0, 1):
        ox = 4 + half * (W // 2)
        x = ox
        for s in (1, 2, 4):
            blit(px, W, P, badge, x, 4, s)
            x += 32 * s + 8
        blit(px, W, SIL, badge, x, 4, 4)
        blit(px, W, P, banner_rows, ox, 140, 4)
        blit(px, W, P, social_rows, ox, 140 + 168, 4)
    write_png(f"{A}/review.png", W, H, px)


if __name__ == "__main__":
    render("snib-badge", badge, 16, (512, 512), keep_svg=True)
    b, s = banner(), social()
    render("banner", ["".join(r) for r in b], 8, (1280, 320))
    render("social-preview", ["".join(r) for r in s], 8, (1280, 640))
    assert "." not in "".join("".join(r) for r in s)  # social preview is opaque
    review(["".join(r) for r in b], ["".join(r) for r in s])
    for f in ("banner", "social-preview"):
        os.remove(f"{A}/{f}.json")  # rebuilt each run; the grids above are the source
    print("ok: snib-badge 512, banner 1280x320, social-preview 1280x640: every pixel checked; review.png, snib-badge.svg: not checked")
