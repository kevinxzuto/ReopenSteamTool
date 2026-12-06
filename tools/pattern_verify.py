"""Validate the signature tables shipped in patterns/.

For every patterns/<channel>/<component>/<sha256>.toml this checks:
  * file name SHA-256 matches the Steam binary (unless --no-hash),
  * each pattern entry's `rva` is a PE .pdata entry, or an explicitly
    marked executable-section address with a matching signature,
  * `sig` matches the bytes at `rva`,
  * `sig` does not resolve to more than one function entry,
  * the [0x...] section key equals FNV-1a 32-bit of `name`.

Exit code 0 = all good, 1 = at least one problem.

Usage:
    python tools/pattern_verify.py [--pattern-root patterns]
                                   [--steam-dir "C:\\Program Files (x86)\\Steam"]
                                   [--component steamclient] [--no-hash] [-v]
"""
import argparse
import hashlib
import os
import re
import struct
import sys
import tomllib

COMPONENT_BINARY = {
    "steamclient": "steamclient64.dll",
    "steamui": "SteamUI.dll",
}


def fnv1a(text):
    h = 0x811C9DC5
    for ch in text.encode("utf-8"):
        h ^= ch
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


class PE:
    """Minimal PE reader: sections, .pdata function ranges, RVA<->offset."""

    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        self.sections = []
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        nsec = struct.unpack_from("<H", self.data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, e_lfanew + 20)[0]
        table = e_lfanew + 24 + opt_size
        for i in range(nsec):
            off = table + i * 40
            name = self.data[off:off + 8].rstrip(b"\0").decode("latin1")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", self.data, off + 8)
            self.sections.append((name, vaddr, vsize, rawptr, rawsize))
        self.ranges = self._pdata()
        self.entries = {r[0] for r in self.ranges}

    def _pdata(self):
        out = []
        for name, vaddr, vsize, rawptr, rawsize in self.sections:
            if name != ".pdata":
                continue
            for i in range(rawsize // 12):
                begin, end, _unwind = struct.unpack_from("<III", self.data, rawptr + i * 12)
                if begin:
                    out.append((begin, end))
        out.sort()
        return out

    def offset(self, rva):
        for _name, vaddr, _vsize, rawptr, rawsize in self.sections:
            if vaddr <= rva < vaddr + rawsize:
                return rawptr + (rva - vaddr)
        return None

    def sha256(self):
        return hashlib.sha256(self.data).hexdigest().lower()


def parse_pattern_toml(text):
    """Return list of dicts: key, name, rva, sig."""
    entries, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^\[0x([0-9A-Fa-f]+)\]$", line)
        if m:
            cur = {"key": int(m.group(1), 16)}
            entries.append(cur)
            continue
        m = re.match(r'^(\w+)\s*=\s*"(.*)"$', line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2)
    return entries


def parse_sig(sig):
    out = []
    for token in sig.split():
        out.append(None if token in ("??", "?") else int(token, 16))
    return out


def find_unique(hay, pattern, limit=8):
    runs, cur, start = [], [], 0
    for i, byte in enumerate(pattern):
        if byte is None:
            if cur:
                runs.append((start, bytes(cur)))
                cur = []
        else:
            if not cur:
                start = i
            cur.append(byte)
    if cur:
        runs.append((start, bytes(cur)))
    if not runs:
        return []
    anchor_off, anchor = max(runs, key=lambda kv: len(kv[1]))
    hits, pos = [], 0
    while len(hits) < limit:
        p = hay.find(anchor, pos)
        if p < 0:
            break
        pos = p + 1
        cand = p - anchor_off
        if cand < 0 or cand + len(pattern) > len(hay):
            continue
        if all(b is None or hay[cand + j] == b for j, b in enumerate(pattern)):
            hits.append(cand)
    return hits


def steam_dir_from_registry():
    try:
        import winreg
    except ImportError:
        return None
    candidates = [
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
    ]
    for root, key, value in candidates:
        try:
            with winreg.OpenKey(root, key) as handle:
                path, _ = winreg.QueryValueEx(handle, value)
                if path and os.path.isdir(path):
                    return os.path.normpath(path)
        except OSError:
            continue
    return None


def verify_pattern_file(path, pe, verbose):
    problems = []
    text = open(path, encoding="utf-8").read()
    entries = parse_pattern_toml(text)
    if not entries:
        problems.append("no pattern entries")
    seen = {}
    for entry in entries:
        name = entry.get("name", "")
        if not name:
            problems.append("entry [0x%08X] has no name" % entry["key"])
            continue
        expected = fnv1a(name)
        if expected != entry["key"]:
            problems.append(
                "key 0x%08X does not match FNV-1a of '%s' (0x%08X)"
                % (entry["key"], name, expected))
        if name in seen:
            problems.append("duplicate name %s" % name)
        seen[name] = entry

        rva_text = entry.get("rva")
        sig_text = entry.get("sig", "")
        rva = int(rva_text, 16) if rva_text else None

        if rva is not None:
            if rva not in pe.entries:
                executable = any(n == ".text" and va <= rva < va + min(vsize, rawsize)
                                 for n, va, vsize, _rawptr, rawsize in pe.sections)
                if entry.get("entry_evidence") != "manual" or not executable or not sig_text:
                    problems.append("%s: rva 0x%X is not a .pdata function entry" % (name, rva))
                else:
                    print("    warning: %s: manually identified entry, not present in .pdata" % name)
            if sig_text:
                off = pe.offset(rva)
                pattern = parse_sig(sig_text)
                if off is None:
                    problems.append("%s: rva 0x%X outside file-backed sections" % (name, rva))
                else:
                    image = pe.data[off:off + len(pattern)]
                    for i, byte in enumerate(pattern):
                        if byte is not None and (i >= len(image) or image[i] != byte):
                            problems.append(
                                "%s: sig does not match at rva 0x%X (byte %d)" % (name, rva, i))
                            break
        elif sig_text:
            hits = find_unique(pe.data, parse_sig(sig_text))
            rvas = []
            for hit in hits:
                for name_, vaddr, _vsize, rawptr, rawsize in pe.sections:
                    if rawptr <= hit < rawptr + rawsize:
                        rvas.append(vaddr + hit - rawptr)
                        break
            funcs = {r for r in rvas if r in pe.entries}
            if not funcs:
                problems.append("%s: sig resolves to no function entry" % name)
            elif len(funcs) > 1:
                problems.append("%s: sig resolves to %d function entries" % (name, len(funcs)))
        else:
            problems.append("%s: entry has neither rva nor sig" % name)

        if verbose:
            print("    %-34s rva=%s" % (name, rva_text))
    return problems


def verify_ipc_file(path):
    try:
        with open(path, "rb") as source:
            root = tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return ["invalid IPC TOML: %s" % exc]
    problems = []
    if not root:
        return ["no IPC interfaces"]
    for interface, table in root.items():
        if not isinstance(table, dict):
            problems.append("%s: expected interface table" % interface)
            continue
        methods = [(name, value) for name, value in table.items() if isinstance(value, dict)]
        if not methods:
            problems.append("%s: no methods" % interface)
        for name, method in methods:
            for field in ("funcHash", "fencepost"):
                value = method.get(field)
                if not isinstance(value, str) or not re.fullmatch(r"0x[0-9A-Fa-f]{1,8}", value):
                    problems.append("%s.%s: invalid %s" % (interface, name, field))
            argc = method.get("argc")
            if type(argc) is not int or not 0 <= argc <= 0xFFFFFFFF:
                problems.append("%s.%s: invalid argc" % (interface, name))
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pattern-root", default="patterns")
    ap.add_argument("--steam-dir", default=None)
    ap.add_argument("--component", default=None)
    ap.add_argument("--no-hash", action="store_true",
                    help="do not require the file name SHA-256 to match the DLL")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    root = os.path.abspath(args.pattern_root)
    if not os.path.isdir(root):
        print("pattern root not found: %s" % root)
        return 1

    steam_dir = args.steam_dir or steam_dir_from_registry()
    if not steam_dir:
        print("Steam directory not found; pass --steam-dir")
        return 1

    failed = False
    checked = 0
    for channel in sorted(os.listdir(root)):
        channel_dir = os.path.join(root, channel)
        if not os.path.isdir(channel_dir) or channel == "__pycache__":
            continue
        for component in sorted(os.listdir(channel_dir)):
            comp_dir = os.path.join(channel_dir, component)
            if not os.path.isdir(comp_dir):
                continue
            if args.component and component != args.component:
                continue
            binary_name = COMPONENT_BINARY.get(component)
            if not binary_name:
                print("skip %s/%s: unknown component" % (channel, component))
                continue
            binary = os.path.join(steam_dir, binary_name)
            if not os.path.isfile(binary):
                print("missing binary: %s" % binary)
                failed = True
                continue
            pe = PE(binary)
            actual_sha = pe.sha256()
            for filename in sorted(os.listdir(comp_dir)):
                if not filename.endswith(".toml"):
                    continue
                stem = filename[:-5].lower()
                path = os.path.join(comp_dir, filename)
                rel = "%s/%s/%s" % (channel, component, filename)
                if not args.no_hash and stem not in actual_sha:
                    print("FAIL %s: filename SHA does not match %s (%s)"
                          % (rel, binary_name, actual_sha))
                    failed = True
                    continue
                if channel == "pattern":
                    problems = verify_pattern_file(path, pe, args.verbose)
                elif channel == "ipc":
                    problems = verify_ipc_file(path)
                else:
                    print("skip %s: unknown channel" % rel)
                    continue
                checked += 1
                if problems:
                    failed = True
                    print("FAIL %s" % rel)
                    for problem in problems:
                        print("   - %s" % problem)
                else:
                    print("ok   %s" % rel)
    print("\n%d table(s) checked, %s" % (checked, "FAILED" if failed else "all good"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
