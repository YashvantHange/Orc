#!/usr/bin/env python3
"""tools/burp_capture.py — screenshot the Burp window as CORROBORATING evidence.

Why this exists at all: neither Burp edition exposes a screenshot tool over MCP, and Montoya has no
UI-capture API, so there is no way to get an image of Burp from inside Burp. Meanwhile the
revalidation lane owes a `poc_photo` verdict on every photo a submitter supplied, and until now
that judgement was made by eye against nothing.

What a capture is, and is not:

  IS      corroboration that our own Burp shows the same thing the submitter's photo claims
  IS NOT  an anchor. `PROVEN_LIVE` needs a transcript T##### id or a named Burp item. A PNG is a
          picture of a claim.

And the standing rule stays: for a measured series, export the results table, never a screenshot -
a 25-row table pastes into a deliverable and an image does not. Prefer text everywhere text works;
the MCP server's `get_active_editor_contents` returns the focused editor as text, which beats a
picture of the same bytes.

THREE THINGS THIS REFUSES TO DO QUIETLY
  1. Ship a black image. A GDI capture of an occluded, minimised or hardware-composited window
     returns uniform pixels that look exactly like a successful capture in a results table. So the
     image is measured, and a near-uniform one is marked UNRELIABLE rather than written as evidence.
  2. Reproduce a licence holder's name. The precedent engagement recorded one visible in a Burp
     title bar, and the rule is to note incidental personal data and not reproduce it. The title
     bar strip is redacted by default.
  3. Claim a capture of a window it could not confirm was in front. "Captured the window" and
     "captured whatever was on top of the window" are different claims.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TITLE_MATCH = "Burp Suite"

# Height in pixels of the strip blacked out as the title bar. A Burp title bar carries the project
# name and, on a licensed build, the licence holder's name - so under-redacting here is a data
# protection failure, not a cosmetic one.
#
# This used to be the constant 38. Measured on this machine at 100% scaling the real strip is 31px,
# so 38 happened to be safe - and at 150% it is ~47px and at 200% ~62px, where 38 leaves part of
# the name visible. A constant that is only correct at one DPI is the "works on my machine" bug in
# its most expensive form, because nothing about the output would look wrong.
#
# So it is derived from system metrics at run time, with a margin, and the floor only applies when
# the metrics are unavailable.
TITLE_STRIP_FLOOR_PX = 38
TITLE_STRIP_MARGIN = 1.6          # Burp draws its own menu bar under the frame caption


def title_strip_px() -> int:
    """Caption + frame + padded border, scaled up for the app's own menu row."""
    try:
        import win32api
        import win32con
        cap = (win32api.GetSystemMetrics(win32con.SM_CYCAPTION)
               + win32api.GetSystemMetrics(win32con.SM_CYFRAME)
               + win32api.GetSystemMetrics(92))        # SM_CXPADDEDBORDER
        if cap > 0:
            return max(int(cap * TITLE_STRIP_MARGIN), TITLE_STRIP_FLOOR_PX)
    except Exception:
        pass
    return TITLE_STRIP_FLOOR_PX


# Kept as a module-level name because _content_metrics crops by it; resolved once per import.
TITLE_STRIP_PX = title_strip_px()

# Blank-capture thresholds, calibrated against measured values (see _content_metrics): a blank
# capture is exactly flat - 1 colour, stddev 0.0, edges 0.0 - while a real Burp window measured
# 502 colours, stddev 26.0, edges 7.46. These sit close to the blank end so content never trips them.
DISTINCT_COLOURS_BLANK = 3
STDDEV_BLANK = 1.5
EDGE_MEAN_BLANK = 0.25


class CaptureError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ window lookup ---
def find_windows(title_contains: str = DEFAULT_TITLE_MATCH) -> list[dict]:
    """Every visible top-level window whose title contains the string, with its geometry."""
    if platform.system() != "Windows":
        raise CaptureError("this capture path is Windows-only (pywin32 GDI)")
    try:
        import win32gui
    except ImportError:
        raise CaptureError("pywin32 is not installed") from None

    found: list[dict] = []
    needle = (title_contains or "").lower()

    def _cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return
        title = win32gui.GetWindowText(hwnd) or ""
        if needle and needle not in title.lower():
            return
        try:
            left, top, right, bottom = win32gui.GetWindowRect(hwnd)
        except Exception:
            return
        if right - left < 200 or bottom - top < 150:
            return                     # a tooltip or a splash, not the application window
        found.append({"hwnd": hwnd, "title": title, "rect": (left, top, right, bottom),
                      "width": right - left, "height": bottom - top,
                      "minimised": bool(win32gui.IsIconic(hwnd))})

    win32gui.EnumWindows(_cb, None)
    found.sort(key=lambda w: w["width"] * w["height"], reverse=True)
    return found


def _foreground(hwnd) -> dict:
    """Try to bring the window forward, and REPORT whether it worked. Never assume it did."""
    import win32gui
    out = {"requested": True, "confirmed": False, "was_minimised": False, "detail": ""}
    try:
        import win32con
        if win32gui.IsIconic(hwnd):
            out["was_minimised"] = True
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            time.sleep(0.45)
        win32gui.SetForegroundWindow(hwnd)
    except Exception as e:
        # SetForegroundWindow fails when the calling process does not own the input focus. That is
        # normal and is precisely why the result is measured rather than trusted.
        out["detail"] = f"{type(e).__name__}: {e}"
    time.sleep(0.35)
    try:
        out["confirmed"] = (win32gui.GetForegroundWindow() == hwnd)
    except Exception as e:
        out["detail"] = out["detail"] or f"{type(e).__name__}: {e}"
    return out


# ----------------------------------------------------------------------- capture ---
def _grab_printwindow(hwnd, width: int, height: int):
    """PrintWindow with PW_RENDERFULLCONTENT: works on an occluded window when it works at all."""
    import win32gui
    import win32ui
    from PIL import Image

    wdc = win32gui.GetWindowDC(hwnd)
    src = win32ui.CreateDCFromHandle(wdc)
    dst = src.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(src, width, height)
    dst.SelectObject(bmp)
    try:
        # 3 == PW_CLIENTONLY|PW_RENDERFULLCONTENT; 2 alone is RENDERFULLCONTENT on Win8.1+
        ok = ctypes.windll.user32.PrintWindow(hwnd, dst.GetSafeHdc(), 2)
        info = bmp.GetInfo()
        bits = bmp.GetBitmapBits(True)
        img = Image.frombuffer("RGB", (info["bmWidth"], info["bmHeight"]), bits,
                               "raw", "BGRX", 0, 1)
        return img, bool(ok)
    finally:
        try:
            win32gui.DeleteObject(bmp.GetHandle())
        except Exception:
            pass
        dst.DeleteDC()
        src.DeleteDC()
        win32gui.ReleaseDC(hwnd, wdc)


def _grab_screen(rect):
    from PIL import ImageGrab
    return ImageGrab.grab(bbox=rect, all_screens=True)


def _content_metrics(img) -> dict:
    """Does this image contain a user interface, or nothing?

    Calibrated, not guessed, and the first two attempts were wrong in a way worth recording:

      attempt 1  fraction of pixels of the most common colour, whole window. A fully blank 800x560
                 capture scored 0.947, because the title bar and border chrome Windows draws are
                 never blank. Any threshold safe enough to avoid false alarms missed the blank.
      attempt 2  the same metric on the interior crop. Blank 0.918, real UI 0.910 - the two were
                 INDISTINGUISHABLE, because a real Burp window is also mostly flat background. A
                 metric that cannot separate the two cases is not a check, and it had already
                 passed a blank capture as OK.
      attempt 3  measured on the interior: distinct colour count, greyscale standard deviation and
                 mean edge energy. Blank -> 1 colour, 0.0, 0.0. Real UI -> 502 colours, 26.0, 7.46.
                 That is the separation a check needs.

    Thresholds sit far from both observations on purpose: an empty capture is exactly flat, so
    anything with real content clears them by orders of magnitude.
    """
    from PIL import ImageFilter, ImageStat

    rgb = img.convert("RGB")
    inset = 8
    box = (inset, TITLE_STRIP_PX, max(rgb.width - inset, inset + 1),
           max(rgb.height - inset, TITLE_STRIP_PX + 1))
    if box[2] > box[0] and box[3] > box[1]:
        rgb = rgb.crop(box)
    if rgb.width * rgb.height > 400_000:
        rgb = rgb.resize((min(rgb.width, 700), min(rgb.height, 700)))
    colours = rgb.getcolors(maxcolors=rgb.width * rgb.height) or []
    grey = rgb.convert("L")
    stddev = ImageStat.Stat(grey).stddev[0]
    edges = ImageStat.Stat(grey.filter(ImageFilter.FIND_EDGES)).mean[0]
    top = max((c[0] for c in colours), default=0)
    return {"distinct_colours": len(colours),
            "stddev": round(stddev, 3),
            "edge_mean": round(edges, 4),
            "most_common_fraction": round(top / float(rgb.width * rgb.height), 5),
            "blank": (len(colours) <= DISTINCT_COLOURS_BLANK
                      or (stddev < STDDEV_BLANK and edges < EDGE_MEAN_BLANK))}


def capture(slug: str, anchor: str = "", note: str = "",
            title_contains: str = DEFAULT_TITLE_MATCH,
            redact_title: bool = True, outdir: Path | None = None) -> dict:
    """Capture the Burp window. Returns a record; writes the PNG and a JSON sidecar.

    `reliability` is the field that matters: OK | UNRELIABLE. An UNRELIABLE capture is still
    written, because deleting it would hide the attempt, but it is labelled and may not be used as
    corroboration.
    """
    from PIL import ImageDraw

    wins = find_windows(title_contains)
    if not wins:
        raise CaptureError(
            f"no visible window whose title contains {title_contains!r}. Burp is not running, or "
            "its window is on another desktop. Nothing was captured.")
    win = wins[0]
    fg = _foreground(win["hwnd"])

    # Re-read geometry: restoring from minimised changes it.
    import win32gui
    left, top, right, bottom = win32gui.GetWindowRect(win["hwnd"])
    width, height = right - left, bottom - top
    if width < 1 or height < 1:
        raise CaptureError(f"window geometry is degenerate ({width}x{height})")

    # Two sources, and they are NOT equivalent:
    #
    #   printwindow  asks the window to render itself. The pixels are the window's, even if
    #                something is on top of it. This is the only source that can honestly be
    #                called "a capture of Burp".
    #   screengrab   copies whatever pixels occupy that screen rectangle right now. If anything
    #                overlaps the window, those are somebody else's pixels.
    #
    # An earlier version fell back to the screen whenever printwindow came back blank and then
    # reported the result as OK. Caught in testing: a deliberately blank window produced a
    # screen-region grab measuring 1,608 colours and was reported as a clean capture of Burp. That
    # is manufactured evidence - the image was real, the thing it was labelled as was not. So the
    # fallback now requires a confirmed-foreground window AND is recorded as the weaker source.
    attempts = {}
    img = None
    method = ""
    printwindow_ok = False
    try:
        img, printwindow_ok = _grab_printwindow(win["hwnd"], width, height)
        attempts["printwindow"] = dict(_content_metrics(img), ok=printwindow_ok)
        method = "printwindow"
    except Exception as e:
        attempts["printwindow"] = {"error": f"{type(e).__name__}: {e}", "ok": False}

    pw_blank = bool(attempts["printwindow"].get("blank")) or not printwindow_ok
    screen_substituted = False
    if pw_blank and fg["confirmed"]:
        try:
            alt = _grab_screen((left, top, right, bottom))
            alt_m = _content_metrics(alt)
            attempts["screengrab"] = dict(alt_m, ok=True)
            if not alt_m["blank"]:
                img, method, screen_substituted = alt, "screengrab", True
        except Exception as e:
            attempts["screengrab"] = {"error": f"{type(e).__name__}: {e}", "ok": False}
    elif pw_blank:
        attempts["screengrab"] = {
            "skipped": "printwindow came back blank, but the window was not confirmed in the "
                       "foreground, so a screen grab of its rectangle would be somebody else's "
                       "pixels labelled as Burp. Not attempted."}

    if img is None:
        raise CaptureError(
            "no capture source worked: " + json.dumps(attempts) +
            ". Nothing was written, which is the correct outcome - a blank or borrowed image is "
            "worse than no image.")

    m = _content_metrics(img)

    strip = title_strip_px()
    redacted = False
    if redact_title and img.height > strip:
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, img.width, strip], fill=(0, 0, 0))
        d.text((6, max(strip // 2 - 6, 2)), "[title bar redacted]", fill=(190, 190, 190))
        redacted = True
    elif redact_title:
        # Too short to redact means too short to be the window we meant to capture.
        reliability_note = f"image is {img.height}px tall, shorter than the {strip}px title strip"
    else:
        reliability_note = ""

    reasons = []
    if m["blank"]:
        reasons.append(
            f"the image has no content: {m['distinct_colours']} distinct colour(s), stddev "
            f"{m['stddev']}, edge energy {m['edge_mean']}. This is a blank capture, not a "
            "screenshot of Burp - it must not be used as corroboration.")
    if not fg["confirmed"]:
        reasons.append("could not confirm the window was in the foreground, so what is in the "
                       "image may be whatever was on top of it")
    if win["minimised"] and not fg["confirmed"]:
        reasons.append("the window was minimised and was not confirmed restored")
    if redact_title and not redacted:
        reasons.append("the title bar could NOT be redacted (image shorter than the title strip), "
                       "so a licence holder's name may be visible - do not share this capture")
    if screen_substituted:
        reasons.append("the window would not render itself (printwindow came back blank), so these "
                       "pixels were copied from the screen rectangle the window occupies. Anything "
                       "overlapping it is in this image. Confirm by eye before citing it.")
    reliability = "OK" if not reasons else "UNRELIABLE"

    out = Path(outdir) if outdir else ROOT / "work" / slug / "revalidation" / "captures"
    out.mkdir(parents=True, exist_ok=True)
    existing = sorted(p for p in out.glob("C-*.png"))
    idx = len(existing) + 1
    name = f"C-{idx:02d}-{_stamp()}"
    png = out / f"{name}.png"
    img.convert("RGB").save(png, "PNG")

    rec = {
        "schema": "burp/capture v1",
        "id": f"C-{idx:02d}",
        "file": png.name,
        "captured_at": _now(),
        "sha256": _sha256_file(png),
        "bytes": png.stat().st_size,
        "size": [img.width, img.height],
        "window_title_matched": title_contains,
        # The title itself is NOT recorded: on a licensed build it carries the licence holder's
        # name, and recording it in the sidecar would defeat redacting it in the image.
        "window_title_recorded": False,
        "window_rect": [left, top, right, bottom],
        "foreground_confirmed": fg["confirmed"],
        "was_minimised": win["minimised"],
        "method": method,
        "content": m,
        "capture_attempts": attempts,
        "pixels_from": ("the window itself (printwindow)" if method == "printwindow"
                        else "the screen rectangle the window occupies - NOT guaranteed to be "
                             "the window's own pixels"),
        "title_bar_redacted": redacted,
        "title_strip_px": strip,
        "title_strip_derived": strip != TITLE_STRIP_FLOOR_PX,
        "reliability": reliability,
        "unreliable_because": reasons,
        "anchor": anchor,
        "note": note,
        "evidence_rule": ("corroboration only - a capture is never an anchor. PROVEN_LIVE needs a "
                          "transcript T##### id or a named Burp item."),
    }
    if not anchor:
        rec["unanchored_warning"] = (
            "no --anchor given. A capture with nothing to corroborate cannot be cited: record the "
            "T##### or the Burp item it belongs to.")
    (out / f"{name}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="capture the Burp window as corroborating evidence")
    ap.add_argument("slug")
    ap.add_argument("--anchor", default="")
    ap.add_argument("--note", default="")
    ap.add_argument("--title-contains", default=DEFAULT_TITLE_MATCH)
    ap.add_argument("--no-redact-title", action="store_true")
    ap.add_argument("--list", action="store_true", help="list candidate windows and exit")
    a = ap.parse_args()
    if a.list:
        for w in find_windows(a.title_contains):
            print(f"{w['width']}x{w['height']}  minimised={w['minimised']}  {w['title']!r}")
        raise SystemExit(0)
    try:
        r = capture(a.slug, anchor=a.anchor, note=a.note,
                    title_contains=a.title_contains, redact_title=not a.no_redact_title)
    except CaptureError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(r, indent=2))
    raise SystemExit(0 if r["reliability"] == "OK" else 1)
