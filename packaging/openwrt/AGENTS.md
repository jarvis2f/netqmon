# OpenWrt packaging guidance

- Packages consume prebuilt, architecture-selected static agent binaries; do not silently substitute an incompatible architecture or ABI.
- Package builds use the pinned SDK matrix in `scripts/release/openwrt-sdk-matrix.json`: every target records the SDK release, archive name and SHA-256, and each archive is fetched with retry/resume and verified before use. The archive and the shared feeds checkout are cached per SDK release; `OPENWRT_SDK_BASE_URL` can point the download at a mirror, and the pinned digest is enforced either way. Do not reintroduce rolling `snapshots` SDKs or an unpinned `openwrt/gh-action-sdk` action.
- Refresh or check the matrix with `scripts/release/verify_openwrt_sdk_matrix.py --remote`; `scripts/release/gen_openwrt_matrix.py` renders the workflow matrix from the same file. `make check-quick` runs `tests/release/test_openwrt_sdk_matrix.py`.
- Keep base and optional `netqmon-agent-priority` versions aligned. The procd service intentionally refuses the priority executable when versions/packages do not match.
- Preserve dependencies for TC/eBPF, IFB, `tc-full`, nftables JSON, ELF, and zlib, and keep UCI/config/init-script behavior covered by `tests/integration/openwrt_luci_packaging.sh`.
- MIPS32r2 remains Experimental/Compatibility-Test in `docs/platform-support-matrix.md`; packaging success is not hardware/JIT validation.
