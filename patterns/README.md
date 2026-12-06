# Embedded signature tables

Each file here is compiled into `ReopenSteamTool.dll` (see
`src/cmake/EmbeddedPatterns.cmake`) and is selected at runtime by the
SHA-256 of the Steam binary on disk.

```
patterns/
  pattern/steamclient/<sha256>.toml   # function signatures for steamclient64.dll
  pattern/steamui/<sha256>.toml       # function signatures for SteamUI.dll
  ipc/steamclient/<sha256>.toml       # interface/vtable map for steamclient64.dll
```

* `<sha256>` is the lowercase SHA-256 of the DLL the table was generated from.
  A table only applies to that exact file; a Steam update stops matching it and
  the upstream tracker / local cache takes over.
* `pattern` tables use one section per function:

  ```toml
  [0x82428E37]              # FNV-1a 32-bit of the name the code looks up
  name = "BBuildAndAsyncSendFrame"
  rva  = "0xD682E0"         # entry point, relative to the image base
  sig  = "48 8B C4 55 ..."  # optional fallback byte signature (?? = wildcard)
  ```

  The key is what the loader looks up (`FindPattern` hashes the C++ name), so it
  must be generated from the *name the source requests*. `name` is informative
  only.
* `rva` is tried first and must point at a real function entry (PE `.pdata`).
  `sig` is scanned only when `rva` is absent.

## Validating

```powershell
python tools/pattern_verify.py --pattern-root patterns
```

The verifier reads the Steam install path from the registry (or `--steam-dir`),
checks that every table matches the SHA-256 in its file name, that each `rva`
is a `.pdata` function entry, that the `sig` matches at that entry and that it
does not resolve to more than one function, and that every section key equals
FNV-1a of its `name`.

## Regenerating for a new Steam build

1. Update Steam and note the new `steamclient64.dll` / `SteamUI.dll` SHA-256.
2. Recover the entry points for the names listed in
   `tools/pattern_names.txt` (Ghidra / or reuse the previous table when the
   signature still resolves to the same function entry).
3. Drop the new TOMLs in the matching directories, run the verifier, then
   rebuild. No code change is required.
