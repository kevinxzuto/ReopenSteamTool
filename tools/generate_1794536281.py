"""Generate SHA-pinned tables for the locally analyzed Steam build 1794536281.

The RVAs are reverse-engineered candidates, not proof of runtime compatibility.
"""
import hashlib
import pathlib
import sys
import tomllib

from pattern_verify import PE, fnv1a

ROOT = pathlib.Path(__file__).resolve().parent.parent
STEAM = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Steam")
CLIENT_SHA = "669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b"
UI_SHA = "2dfb0a5d50dd90667549cc7d413c7bfb0794c9af4ebaf08bf1cf7d938a11ea93"
CLIENT = {
    "BBuildAndAsyncSendFrame": 0xD682E0, "BuildDepotDependency": 0x4ED110,
    "BuildSpawnEnvBlock": 0xA1C5D0, "CheckAppOwnership": 0xA03A70,
    "ConfigStoreGetBinary": 0x5EFD90, "CUtlBufferEnsureCapacity": 0xD1B3F0,
    "CUtlMemoryGrow": 0xE95C0, "FindOrCreateKey": 0xD9EBF0,
    "GetAppDataFromAppInfo": 0x4DE420, "GetAppIDForCurrentPipe": 0x9B5A80,
    "GetOrAddAppData": 0x4DF790, "GetPackageInfo": 0x4DF9F0,
    "GetPipeClient": 0x8C50B0, "IPCProcessMessage": 0x8C46C0,
    "MarkLicenseAsChanged": 0xA100B0, "OptedInMask": 0x61B190,
    "PchMsgNameFromEMsg": 0xD4C460, "ProcessPendingLicenseUpdates": 0x9FA540,
    "ReadAsBinary": 0xDA1810, "RecvPkt": 0x5D3030,
    "SendCallbackToPipe": 0x908130, "SpawnProcess": 0xA1E050,
}
UI = {
    "BuildCompleteAppOverviewChange": 0x634280,
    "CSteamUIAppControllerRunFrame": 0x64BA30, "FillInAppOverview": 0x63B0D0,
    "GetAppByID": 0x63D900, "MarkAppChange": 0x6CF3B0,
    "RepeatedFieldUint32_Add": 0x72CAF0,
}
IPC = {
    "IClientUser": (1, {
        "GetSteamID": ("D6FC3200", "D7058CA5", 0),
        "GetAppOwnershipTicketExtendedData": ("C7E71245", "C8449840", 2),
        "RequestEncryptedAppTicket": ("25D6BB1D", "2646B663", 2),
        "GetEncryptedAppTicket": ("E0468CB4", "E0B80200", 1),
    }),
    "IClientUtils": (4, {
        "GetAppID": ("09607EC4", "0AFE7552", 0),
        "GetAPICallResult": ("2D3D3947", "2EDF5EE6", 3),
    }),
}


def write_table(component, filename, expected, entries):
    pe = PE(STEAM / filename)
    if hashlib.sha256(pe.data).hexdigest() != expected:
        raise ValueError(f"{filename}: unexpected SHA-256")
    lines = ["# Candidate RVAs for Steam build 1794536281; runtime validation required.", ""]
    for name, rva in sorted(entries.items()):
        off = pe.offset(rva)
        if off is None:
            raise ValueError(f"{name}: RVA is not file-backed")
        # Exact bytes serve as an independent entry check for the pinned binary.
        sig = " ".join(f"{byte:02X}" for byte in pe.data[off:off + 16])
        lines.extend([f"[0x{fnv1a(name):08X}]", f'name = "{name}"',
                      f'rva = "0x{rva:X}"', f'sig = "{sig}"'])
        if name in ("GetAppIDForCurrentPipe", "GetPipeClient"):
            lines.append('entry_evidence = "manual"')
        lines.append("")
    path = ROOT / "patterns" / "pattern" / component / f"{expected}.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    tomllib.loads(path.read_text(encoding="utf-8"))


def main():
    write_table("steamclient", "steamclient64.dll", CLIENT_SHA, CLIENT)
    write_table("steamui", "SteamUI.dll", UI_SHA, UI)
    lines = ["# IPC fields observed unchanged in historical upstream tables.",
             "# Current-build compatibility has not yet been verified at runtime.", ""]
    for interface, (interface_id, methods) in IPC.items():
        lines.extend([f"[{interface}]", f"interface_id = {interface_id}", ""])
        for name, (func_hash, fencepost, argc) in methods.items():
            lines.extend([f"[{interface}.{name}]", f'funcHash = "0x{func_hash}"',
                          f'fencepost = "0x{fencepost}"', f"argc = {argc}", ""])
    path = ROOT / "patterns" / "ipc" / "steamclient" / f"{CLIENT_SHA}.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    assert len(tomllib.loads(path.read_text(encoding="utf-8"))) == 2


if __name__ == "__main__":
    main()
