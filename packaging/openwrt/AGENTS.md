# OpenWrt packaging guidance

- Packages consume prebuilt, architecture-selected static agent binaries; do not silently substitute an incompatible architecture or ABI.
- Keep base and optional `netqmon-agent-priority` versions aligned. The procd service intentionally refuses the priority executable when versions/packages do not match.
- Preserve dependencies for TC/eBPF, IFB, `tc-full`, nftables JSON, ELF, and zlib, and keep UCI/config/init-script behavior covered by `tests/integration/openwrt_luci_packaging.sh`.
- MIPS32r2 remains Experimental/Compatibility-Test in `docs/platform-support-matrix.md`; packaging success is not hardware/JIT validation.
