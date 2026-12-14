# AX5 Flasher

A local web app that walks through putting a lightweight Generic System Image (GSI) on an Android phone,
built with the Oppo AX5 (A5 2018) in mind:

1. **Connect**: detects the phone over adb / fastboot.
2. **Inspect & back up**: reads device properties, works out the GSI variant the phone needs
   (arm64 / a64 / arm, A/B or A-only, VNDK-lite) and copies photos and files to `backups/`.
3. **Unlock bootloader**: reboots to fastboot, reads bootloader state, runs the official
   `fastboot flashing unlock` / `fastboot oem unlock`.
4. **Choose GSI**: curated list of lightweight GSIs, lists GitHub release files and marks the ones that
   match the phone, downloads them, decompresses `.xz` / `.gz` / `.zip`.
5. **Flash**: checks the image and bootloader state, then runs `erase system`, `flash system`, `-w`, `reboot`.

## Run

```
python server.py [--port 8765]
```

Open http://127.0.0.1:8765. Needs Python 3.9+ and Android SDK platform-tools (adb, fastboot).
No other dependencies. Optional: set `GITHUB_TOKEN` to lift GitHub's 60 requests/hour limit when
listing releases.

Tests (no phone needed): `python -m unittest discover -s tests -v`

## Safety

Phone:
- **Dry run is ON by default**: unlock and flash commands are printed, not run. Turn it off in the header.
- Unlock and flash need a typed confirmation (`UNLOCK`, `FLASH`) plus a browser confirmation when live.
- Flashing refuses to run if the bootloader does not report `unlocked: yes`, if the image has no
  sparse / ext4 / erofs signature, or if its filesystem is larger than the system partition.
- Unlock and flash refuse to run if the bootloader reports a low battery (`battery-soc-ok: no`);
  the device info warns below 50%.
- Every fastboot/adb command has a timeout, so an unplugged phone cannot hang a job.
- Only one phone operation runs at a time, and phone operations cannot be cancelled midway.

Server:
- Listens on 127.0.0.1 only (not configurable). Rejects other `Host` headers (DNS rebinding),
  foreign `Origin`s, requests without the app's custom header, non-JSON bodies and bodies over 64 KiB.
- Strict Content-Security-Policy, no framing, no referrer.
- Downloads: https only, including every redirect; refuses private / loopback addresses; 8 GiB cap;
  checks free disk space; writes to `.part` and renames when complete; records a SHA-256 next to each
  file and verifies it when GitHub publishes one.
- Decompression writes atomically too, so an interrupted run never leaves a truncated `.img`.
- File names from the browser must be plain names inside `downloads/` or `images/`.
- Every job is logged to `logs/`.

## Limits (read this)

- **Oppo does not offer an official bootloader unlock for most models.** If `fastboot flashing unlock`
  is refused, this tool cannot go further: community methods are model-specific and not automated here.
- A GSI that matches the variant may still fail to boot on an old (Android 8.1) vendor. Start with older,
  vanilla builds (Android 10-11 era) and try others if it bootloops.
- Going back to stock needs Oppo's firmware for your exact model and Oppo's own flashing tool.

## Folders

- `downloads/`: downloaded files (you can also drop files here manually)
- `images/`: decompressed `.img` files
- `backups/`: phone backups
- `logs/`: one log file per job

All four are git-ignored.
