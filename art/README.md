# Art

<p align="center"><img src="snib-badge.png" alt="Snib, the agentbox mascot, holding up its task pass" width="128"></p>

Snib is agentbox's mascot: a small lockbox with feet that gives every agent task a sealed room. Here Snib holds up a
task pass. The pass has a gold clip, a mint photo, two lines of text, and a gold bar that runs out: the pass is short-lived.

Snib's style guide is agentbox's [mascot/README.md](https://github.com/dbabi/agentbox/blob/main/mascot/README.md). Its
palette, sizes and rules apply here unchanged: whole-number scales only, no smoothing, no colors outside the palette,
no flips.

## Files

| File | Size (px) | For |
|---|---|---|
| `snib-badge.png`, `.svg` | 512 × 512 | Snib with its pass. Show at 32, 64, 128 or 256 px wide. |
| `banner.png` | 1280 × 320 | Top of the README, at `width="640"`. |
| `social-preview.png` | 1280 × 640 | GitHub repo Settings, Social preview. Fully opaque. |
| `review.png` | | Each image on white and GitHub dark, and the pose as a silhouette. |
| `src/snib32.json` | 32 × 32 grid | agentbox's master, copied as is. |
| `snib-badge.json` | 32 × 32 grid | Written by the build. Do not edit. |
| `tools/px.py`, `tools/sheet.py` | | agentbox's renderer and sheet helpers, copied as is. |
| `build.py` | | Makes every file above. It checks every pixel of `snib-badge.png`, `banner.png` and `social-preview.png` against its grid, but not `review.png` or the SVG. |

## Rebuild

From the repo root, with Python 3 (standard library only):

```sh
python3 -I art/build.py
```

To change the pass, edit `BADGE` in `build.py`: one character per pixel, `_` keeps the pixel underneath.
