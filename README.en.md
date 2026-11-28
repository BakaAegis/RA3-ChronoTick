# RA3-ChronoTick

[简体中文](README.md)

RA3-ChronoTick improves simulation throughput in **Command & Conquer: Red Alert 3 1.12** on Windows. It does not unlock rendering FPS or change the simulation tick length.

## Compat and Turbo

- **Compat is the default.** With no mode or LAN configuration, v0.3 uses the v0.1 stock-compatible path, preserving stock collision order and query results.
- **Single-player Turbo is opt-in.** Before launching the game, create `RA3Turbo.mode` beside the DLLs with the exact contents `turbo-pair`. This enables TurboBatch and the compact Pair store. Do not use this switch for multiplayer.
- **Set Turbo parallelism (optional).** Exit the game, then create a plain-text file named `RA3Turbo.workers` beside the two patch DLLs. Do not add a `.txt` extension. Write only an integer from `1` to `8`, such as `6`, not `workers=6`. The setting is read at the next launch and applies only to Turbo. A missing or empty file defaults to `4`. An invalid value selects Compat instead and is reported in `RA3Optimization.log`. The value caps batch parallelism; it does not pin threads to CPU cores.
- **Switch before starting the game.** Exit the game, remove `RA3Turbo.mode`, and relaunch to return to Compat. Do not mix Turbo with stock or Compat saves or replays.

## Automatic LAN Modes

LAN negotiation is off by default. When configured, it uses a separate IPv4 UDP control channel on port `38124`, without modifying native game packets. Two-phase commit binds the human roster (including observers), map, assets, and simulation contract to a single start attempt. A matching pair can lock TurboBatch + Pair before world initialization. Stock peers, mismatches, or timeouts before Commit select Compat. Missing acknowledgements after Commit block the start instead of mixing modes.

Use only with two endpoints on a trusted LAN. With the game closed, create a three-line `RA3LanAuto.config` beside the DLLs on both peers: the same two LAN IPv4 addresses, one per line in either order, then the same private random 32-byte key as 64 hexadecimal characters. No key is bundled. PowerShell 7 can generate one with `[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))`. Select each peer's own IP in the game. The 1.12 process must use `-config` with the stock English `RA3_english_1.12.SkuDef` and a stock map; Mod overrides, unsupported assets, or unmatched contracts cannot negotiate Turbo. LAN configuration overrides `RA3Turbo.mode`. Remove it and restart to disable negotiation. Check the `WORLD` line in `RA3LanAuto.log` for the selected mode.

| Same-host live test | Result |
| --- | --- |
| Two patched trainer-compatible peers, 4 vs. 8 workers | Automatically locked Turbo on the same attempt and reached results without `Out of Sync`. |
| Patched host plus stock Steam guest | Patched host started in Compat without committing Turbo. Full mixed-match settlement was not tested. |
| Dropped Commit acknowledgements | Host timed out without issuing a native start; neither peer entered the match. |

These live results are from the isolated pilot. The public build checks the Steam, EA and trainer-compatible native layouts offline; Steam/EA v0.3 LAN, cross-profile Turbo, cross-machine LAN and private servers are not live-verified. No relay or anti-cheat compatibility is promised. No dual-instance hooks, CD-key tools, or loss injection are included.

## What Changed

- **Multi-gap (Compat):** Predicts occupancy-list pointer strides and verifies them against the real links. Stops at the first hit without changing search order or miss behavior.
- **Active Positive Memo (Compat):** Reuses confirmed hits within a guarded dispatch and invalidates them on grid writes or lifecycle changes.
- **TurboBatch (Turbo):** Freezes inputs for one dispatch and sends read-only occupancy queries to workers. The main thread uses confirmed positive results only while live inputs and generations still match. Misses and stale results still use the stock query.
- **Compact Pair store (Turbo):** Replaces the stock collision-pair table with a single store for creation, retirement, dispatch, and cleanup. Dispatch uses a fixed order, and endpoint indexing limits cleanup work. Once Pair takes over, the stock table is no longer maintained; a global kill aborts the match instead of silently switching back.

## Supported Executables

These SHA-256 values refer to `Data/RA3_1.12.game`, not the launcher:

| Build | SHA-256 | Mode |
| --- | --- | --- |
| Steam 1.12 stock | `DC54C54AA40D48BF2605CD5616F01E19FB1B3859B9DBE03DFA6DC28E6921E4B0` | Compat |
| Steam 1.12 LAA, flag only | `1CC9A1D6D5455FD2566B187EAA18E97D66C8E96A83DFEBBB90E122EC05B6F78D` | Compat / Turbo |
| Steam 1.12 LAA, PE checksum updated | `29AA6B66FC298188FA42DF7218A1DEA7E181A946A54D0D8841000906F9F4D98E` | Compat / Turbo |
| EA 1.12 without LAA | No original sample; derived values below | Unverified and not accepted |
| EA 1.12 4 GB (LAA), exact sample | `419334D833C26AD2C19AA31EE3B5FE21DA7CFE1025BD682898E7582C406EEBC6` | Compat / Turbo |
| Trainer-compatible 1.12, no LAA | `CFCE08100E5BC7DC56254A7B9E05E3EC2444EACD46C8D468B97E5C77C6C3902D` | Compat |
| Trainer-compatible 1.12, LAA | `BBB20686222678209DD16F11FBD8F2025072FE3F2D851EECEFD83639C5AEC0FD` | Compat / Turbo |

Turbo requires a supported Large Address Aware (LAA, also called the 4 GB patch) executable. The tested EA sample already has LAA set. ChronoTick does not change the flag or modify the executable on disk. Unknown hashes and unexpected hook bytes bypass optimization.

Clearing LAA in the EA sample while retaining its PE checksum gives `6235BE7BC08AC3C3DD53C139BCBEDA32907CD178BB707177EC8D188613E90A88`. Recomputing the PE checksum after clearing LAA gives `3A6D154E39A0E8A9E70A156E2EFC556CD8250B56E8B7DDA180CBBE13EC9B2806`. The sample's stored checksum does not match its recomputed checksum; neither derivative is a verified stock EA hash or accepted by the loader.

## Measured Results and Validation

These Windows measurements use the same high-pressure GenEvo save on `trainer-compatible 1.12`:

| Comparison | Measured TPS |
| --- | ---: |
| Multi-gap → Multi-gap + Active Positive Memo | 4.604 → 5.094 (+10.64%) |
| Compat → TurboBatch, 4 workers (same tick window, separate launches) | 7.834 → 9.871 (+26.0%) |
| TurboBatch → TurboBatch + Pair, 4 workers (same-process A/B) | 8.908 → 10.750 (+20.68%) |

Each row is an independent comparison. In particular, 9.871 and 8.908 are TurboBatch measurements from different runs. Do not combine them into a single stock-to-v0.2 benchmark.

| Scope | Result |
| --- | --- |
| Trainer-compatible Turbo LAN | One full same-host match with 4 vs. 8 workers completed without `Out of Sync`. Both peers exercised Batch and Pair. This is not cross-machine or per-tick state, RNG, and event validation. |
| Steam LAA and the exact EA LAA sample | Both launched and entered a single-player skirmish; logs confirmed Pair took over. Steam/EA Turbo LAN, cross-version LAN, and high-load TPS are unverified. |

The isolated test directory omitted the stock `Data/Cursors` assets, causing the missing mouse pointer in that setup. This was a test setup issue, not a windowed-mode defect. Keep the game's cursor assets in place for a normal installation.

## Install, Disable, and Build

1. Exit RA3. Place `d3d9.dll` and `CnCFpsUnlocker.dll` beside your own `Data/RA3_1.12.game`. Back up any existing same-name files first. Do not stack Direct3D proxies. Tacitus is not bundled or required; running both is unverified.
2. Launch RA3 1.12. `RA3Optimization.log` reports the selected profile and startup status. With no mode or LAN configuration, the patch uses Compat. Heavy CSV diagnostics are off by default.
3. To disable the patch, create an empty `RA3Optimization.kill` beside the DLLs. Compat falls back to stock; Turbo aborts the current match if Pair has taken over. To uninstall, exit the game, remove the two DLLs and their logs/settings, and restore any files you backed up.

Build on Windows with the Visual Studio x86 C++ tools, Windows SDK and .NET Framework compiler:

```powershell
.\build-release.ps1 -V03
```

The two runtime DLLs are built under `dist/v0.3/bin`. No game binaries or local dual-instance tools are included.

## License and Credits

GPL v3. The TPS optimizations were developed independently. The Direct3D 9 proxy, managed bootstrap and patching helpers are based on **SAGE Unlocked** by TheeHorse, with upstream credits to isma3iloiso, CNCStuff and apitrace. This project is not affiliated with Electronic Arts.
