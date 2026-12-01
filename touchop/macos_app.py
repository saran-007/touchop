"""Build a headless macOS touchop.app bundle with AppIcon.icns so 1Password's
Touch ID biometric prompt displays the custom touchop app name and icon.
"""

from __future__ import annotations

import os
import pathlib
import platform
import shutil
import subprocess
import tempfile

from . import __version__
from .config import LAUNCHD_LABEL

LSREGISTER = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

LAUNCHER_C = r"""
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile pid_t g_child = -1;

static void forward_signal(int sig) {
    if (g_child > 0) {
        kill(g_child, sig);
    }
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "touchop.app launcher: missing target command\n");
        return 2;
    }

    struct sigaction sa;
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        execv(argv[1], &argv[1]);
        perror("execv");
        _exit(127);
    }

    g_child = pid;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return 1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
"""


def app_bundle_path() -> pathlib.Path:
    return pathlib.Path.home() / "Applications" / "touchop.app"


def bundled_icon_png() -> pathlib.Path | None:
    candidates = [
        pathlib.Path(__file__).resolve().parent / "assets" / "icon.png",
        pathlib.Path(__file__).resolve().parent.parent / "assets" / "icon.png",
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def _build_icns(png_src: pathlib.Path, icns_dst: pathlib.Path) -> bool:
    sips = shutil.which("sips")
    iconutil = shutil.which("iconutil")
    if not (sips and iconutil):
        return False

    sizes = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        iconset = pathlib.Path(tmp) / "AppIcon.iconset"
        iconset.mkdir()
        for fname, px in sizes:
            out_png = iconset / fname
            res = subprocess.run(
                [sips, "-z", str(px), str(px), str(png_src), "--out", str(out_png)],
                capture_output=True,
            )
            if res.returncode != 0:
                return False
        icns_dst.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [iconutil, "-c", "icns", str(iconset), "-o", str(icns_dst)],
            capture_output=True,
        )
        return res.returncode == 0 and icns_dst.exists()


def _build_launcher_binary(dst: pathlib.Path) -> bool:
    clang = shutil.which("clang")
    if not clang:
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        c_file = pathlib.Path(tmp) / "launcher.c"
        c_file.write_text(LAUNCHER_C, encoding="utf-8")
        res = subprocess.run([clang, "-O2", "-Wall", "-o", str(dst), str(c_file)], capture_output=True)
        if res.returncode != 0:
            return False
    os.chmod(dst, 0o755)
    return True


def build_macos_app_bundle(bundle_dir: pathlib.Path | None = None) -> pathlib.Path | None:
    """Create ~/Applications/touchop.app with AppIcon.icns and a signed Mach-O launcher.

    Returns the executable path inside the bundle, or None if clang/icon tools are unavailable.
    """
    if platform.system() != "Darwin":
        return None

    app_dir = bundle_dir or app_bundle_path()
    contents = app_dir / "Contents"
    macos_dir = contents / "MacOS"
    resources_dir = contents / "Resources"
    exe_path = macos_dir / "touchop"
    icns_path = resources_dir / "AppIcon.icns"

    if app_dir.exists():
        shutil.rmtree(app_dir)
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    if not _build_launcher_binary(exe_path):
        shutil.rmtree(app_dir, ignore_errors=True)
        return None

    icon_png = bundled_icon_png()
    if icon_png:
        _build_icns(icon_png, icns_path)

    info_plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>touchop</string>
    <key>CFBundleExecutable</key>
    <string>touchop</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>touchop</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>{__version__}</string>
    <key>CFBundleVersion</key>
    <string>{__version__}</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
"""
    (contents / "Info.plist").write_text(info_plist, encoding="utf-8")

    # Ad-hoc sign the bundle so macOS and 1Password recognize its bundle identifier and icon.
    codesign = shutil.which("codesign")
    if codesign:
        subprocess.run(
            [codesign, "--force", "--deep", "--sign", "-", "--identifier", LAUNCHD_LABEL, str(app_dir)],
            capture_output=True,
        )

    if os.path.exists(LSREGISTER):
        subprocess.run([LSREGISTER, "-f", str(app_dir)], capture_output=True)

    return exe_path
