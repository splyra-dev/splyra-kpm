# splyra-kpm

Standalone KernelPatch module and userspace PoC client for the Splyra kernel bridge.

## Build and test

```sh
python3 kpm/build.py clean all
python3 -m unittest discover -s tests -v
make -C kpm clean all
```

The builder resolves the Android NDK from standard environment variables and keeps its
KernelPatch checkout in the ignored `kpm/.cache/KernelPatch` directory by default.
Use `--kp-dir PATH` / `KP_DIR=PATH` to select an existing KernelPatch checkout. Build
flags and post-link `llvm-nm` / `llvm-readelf` checks are enforced by `build.py`.

## Release

Push a `vX.Y.Z` tag. The `release.yml` workflow builds and audits the module, attaches
`splyra_bridge-X.Y.Z.kpm` and `SHA256SUMS.txt` to the GitHub Release, and attempts a
Telegram announcement. `workflow_dispatch` uploads the same artifacts for verification.

### Telegram Actions configuration

For Telegram forwarding, configure these repository settings in **Settings → Secrets
and variables → Actions**:

- Secret `TELEGRAM_BOT_TOKEN`: token from BotFather. Keep it private; never commit it.
- Variable `TELEGRAM_CHAT_ID`: destination chat/channel ID. Optional; defaults to
  `@Splyra`. The bot must be allowed to post in the destination.

The workflow uses `continue-on-error`, so release publication still succeeds if Telegram
is not configured or the notification endpoint is temporarily unavailable.

## ABI status

`include/splyra_kpm_abi.h` is the MIT-licensed shared C contract: it owns the prctl
magic, frozen command numbers `1..25` and `0x100..0x103`, protocol constants, and
userspace-facing payload structs. Kernel-private state and KernelPatch declarations
remain in `kpm/splyra_bridge.h`, which includes the shared ABI. ABI version is
`SPLYRA_KPM_ABI_VER = 1`; do not renumber existing commands. Before integrating new
payloads into Splyra, compare C layout against `kernel_lib.zig` and add compile-time
size/offset assertions for each exchanged struct.
