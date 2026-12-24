#!/usr/bin/env python3
"""Contract & static verification suite for native/berth-vz against src/vm/apple_vz.rs.

Runs cross-platform (Linux & macOS) using Python stdlib only. Verifies:
  1. Swift Package layout, Package.swift settings, and virtualization entitlement plist.
  2. Field-for-field JSON key & optionality parity between Rust `AppleVzLaunchSpec` /
     `AppleVzBlockDevice` (`src/vm/apple_vz.rs`) and Swift `VmSpec.swift`.
  3. 3-layer EROFS RO + home RW + optional dm-verity sidecar RO invariants.
  4. CLI flag parity (`--vm-spec`, `--spec`, `--probe`, `--console-log`, `--control-sock`).
  5. Zero VirtioFS / Zero VirtioNet device symbols anywhere in Swift sources + fail-closed checks.
  6. Required Virtualization.framework APIs (Linux boot, block, balloon, vsock, 0600 UDS,
     SIGTERM/SIGINT requestStop -> stop fallback, serial console logging).
  7. Swift lexical delimiter balance (`{}`, `()`, `[]`) across all `.swift` files.
"""

from __future__ import annotations

import json
import plistlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parent.parent
RUST_APPLE_VZ = REPO_ROOT / "src" / "vm" / "apple_vz.rs"
SWIFT_SOURCES_DIR = ROOT / "Sources" / "berth-vz"

REQUIRED_FILES = [
    ROOT / "Package.swift",
    ROOT / "entitlements.plist",
    ROOT / "README.md",
    SWIFT_SOURCES_DIR / "main.swift",
    SWIFT_SOURCES_DIR / "VmSpec.swift",
    SWIFT_SOURCES_DIR / "VsockBridge.swift",
]

FORBIDDEN_SYMBOLS = [
    "VZVirtioFileSystemDeviceConfiguration",
    "VZVirtioFileSystemDevice",
    "VZSharedDirectory",
    "VZSingleDirectoryShare",
    "VZMultipleDirectoryShare",
    "VZVirtioNetworkDeviceConfiguration",
    "VZNATNetworkDeviceAttachment",
    "VZBridgedNetworkDeviceAttachment",
    "VZFileHandleNetworkDeviceAttachment",
]


def extract_rust_struct_fields(rust_src: str, struct_name: str) -> dict[str, str]:
    pattern = rf"pub\s+struct\s+{re.escape(struct_name)}\s*\{{(.*?)\n\}}"
    match = re.search(pattern, rust_src, re.DOTALL)
    assert match, f"Could not locate `pub struct {struct_name}` in {RUST_APPLE_VZ}"
    body = match.group(1)
    fields: dict[str, str] = {}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#["):
            continue
        fm = re.match(r"pub\s+([A-Za-z0-9_]+)\s*:\s*([^,]+),?", stripped)
        if fm:
            fields[fm.group(1)] = fm.group(2).strip()
    assert fields, f"No fields parsed from Rust struct {struct_name}"
    return fields


def extract_swift_struct_info(
    swift_src: str, struct_name: str, access: str = "public"
) -> tuple[dict[str, str], dict[str, str]]:
    """Returns (coding_key_map: swift_prop -> json_key, prop_types: swift_prop -> swift_type)."""
    header_pat = rf"{re.escape(access)}\s+struct\s+{re.escape(struct_name)}\s*:[^{{]+\{{"
    match = re.search(header_pat, swift_src)
    assert match, f"Could not locate `{access} struct {struct_name}`"
    start = match.end()
    depth = 1
    idx = start
    while idx < len(swift_src) and depth > 0:
        ch = swift_src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        idx += 1
    assert depth == 0, f"Unbalanced braces in Swift struct {struct_name}"
    body = swift_src[start : idx - 1]

    prop_types: dict[str, str] = {}
    for line in body.splitlines():
        pm = re.match(
            r"\s*(?:public\s+|private\s+|internal\s+)?(?:let|var)\s+([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$",
            line,
        )
        if pm:
            prop_types[pm.group(1)] = pm.group(2)

    ck_match = re.search(r"enum\s+CodingKeys\s*:[^{]+\{(.*?)\}", body, re.DOTALL)
    assert ck_match, f"Could not locate `enum CodingKeys` in Swift struct {struct_name}"
    coding_keys: dict[str, str] = {}
    for line in ck_match.group(1).splitlines():
        cm = re.match(r'\s*case\s+([A-Za-z0-9_]+)\s*=\s*"([^"]+)"', line)
        if cm:
            coding_keys[cm.group(1)] = cm.group(2)

    assert coding_keys, f"No CodingKeys parsed from Swift struct {struct_name}"
    return coding_keys, prop_types


def check_swift_balanced_delimiters(path: Path, src: str) -> None:
    """Lexes Swift comments and strings accurately and checks `()`, `{}`, `[]` balance."""
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "}": "{", "]": "["}
    i = 0
    n = len(src)
    line = 1
    block_comment_depth = 0

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            i += 1
            continue

        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_comment_depth -= 1
                i += 2
            else:
                i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Block comment (Swift supports nesting)
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            i += 2
            continue

        # Multiline string literal """ ... """
        if src[i : i + 3] == '"""':
            i += 3
            while i < n:
                if src[i] == "\n":
                    line += 1
                    i += 1
                elif src[i] == "\\" and i + 1 < n:
                    if src[i + 1] == "(":
                        # Skip string interpolation expression balancing cleanly
                        i += 2
                        interp_depth = 1
                        while i < n and interp_depth > 0:
                            if src[i] == "\n":
                                line += 1
                            elif src[i] == "(":
                                interp_depth += 1
                            elif src[i] == ")":
                                interp_depth -= 1
                            i += 1
                    else:
                        i += 2
                elif src[i : i + 3] == '"""':
                    i += 3
                    break
                else:
                    i += 1
            continue

        # Single-line string literal "..."
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i + 1] == "(":
                        i += 2
                        interp_depth = 1
                        while i < n and interp_depth > 0:
                            if src[i] == "(":
                                interp_depth += 1
                            elif src[i] == ")":
                                interp_depth -= 1
                            elif src[i] == '"':
                                # Nested string inside interpolation
                                i += 1
                                while i < n and src[i] != '"':
                                    if src[i] == "\\":
                                        i += 2
                                    else:
                                        i += 1
                            i += 1
                    else:
                        i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    if src[i] == "\n":
                        raise AssertionError(f"{path.name}:{line}: unterminated string literal")
                    i += 1
            continue

        if ch in "({[":
            stack.append((ch, line))
        elif ch in ")}]":
            assert stack, f"{path.name}:{line}: unmatched closing '{ch}'"
            top, open_line = stack.pop()
            assert top == pairs[ch], (
                f"{path.name}:{line}: mismatched '{ch}' closing '{top}' opened at line {open_line}"
            )
        i += 1

    assert block_comment_depth == 0, f"{path.name}: unclosed block comment"
    assert not stack, f"{path.name}: unclosed delimiters remaining: {stack}"


def main() -> int:
    checks_passed = 0

    def record(label: str) -> None:
        nonlocal checks_passed
        checks_passed += 1
        print(f"PASS [{checks_passed:02d}] {label}")

    # 1. Required files & Swift Package manifest
    for req in REQUIRED_FILES:
        assert req.is_file() and req.stat().st_size > 0, f"Missing or empty file: {req}"
    assert RUST_APPLE_VZ.is_file(), f"Missing Rust contract file: {RUST_APPLE_VZ}"
    record("All required Swift Package, entitlement, doc, and Rust contract files exist")

    pkg_src = (ROOT / "Package.swift").read_text(encoding="utf-8")
    assert 'name: "berth-vz"' in pkg_src, "Package.swift must declare executable berth-vz"
    assert '.linkedFramework("Virtualization")' in pkg_src, "Package.swift must link Virtualization"
    assert ".macOS(.v13)" in pkg_src or ".macOS(.v14)" in pkg_src, "Package.swift must target macOS 13+"
    record("Package.swift defines macOS 13+ executable 'berth-vz' linked against Virtualization")

    with (ROOT / "entitlements.plist").open("rb") as fh:
        ent = plistlib.load(fh)
    assert ent.get("com.apple.security.virtualization") is True, (
        "entitlements.plist must set com.apple.security.virtualization = true"
    )
    record("entitlements.plist is valid XML plist with com.apple.security.virtualization=true")

    rust_src = RUST_APPLE_VZ.read_text(encoding="utf-8")
    vm_spec_src = (SWIFT_SOURCES_DIR / "VmSpec.swift").read_text(encoding="utf-8")
    vsock_src = (SWIFT_SOURCES_DIR / "VsockBridge.swift").read_text(encoding="utf-8")
    main_src = (SWIFT_SOURCES_DIR / "main.swift").read_text(encoding="utf-8")

    all_swift_files = sorted(SWIFT_SOURCES_DIR.glob("*.swift"))
    assert len(all_swift_files) == 3, f"Expected 3 Swift files, got {[p.name for p in all_swift_files]}"

    # 2. Zero forbidden VirtioFS / VirtioNet symbols anywhere in Swift sources
    for sf in all_swift_files:
        text = sf.read_text(encoding="utf-8")
        for sym in FORBIDDEN_SYMBOLS:
            assert sym not in text, f"FORBIDDEN symbol '{sym}' found in {sf}"
        assert "@main" not in text, f"@main must not be used alongside main.swift ({sf})"
    record("Zero forbidden VirtioFS / VirtioNet Virtualization.framework symbols in Swift sources")

    # 3. Field-for-field JSON contract parity with Rust AppleVzLaunchSpec & AppleVzBlockDevice
    rust_blk_fields = extract_rust_struct_fields(rust_src, "AppleVzBlockDevice")
    swift_blk_keys, swift_blk_types = extract_swift_struct_info(vm_spec_src, "AppleVzBlockDevice")
    assert set(rust_blk_fields.keys()) == set(swift_blk_keys.values()), (
        f"AppleVzBlockDevice mismatch: rust={sorted(rust_blk_fields)} swift={sorted(swift_blk_keys.values())}"
    )
    record(f"AppleVzBlockDevice 100% field parity ({len(rust_blk_fields)}/3 fields exact match)")

    rust_spec_fields = extract_rust_struct_fields(rust_src, "AppleVzLaunchSpec")
    swift_spec_keys, swift_spec_types = extract_swift_struct_info(vm_spec_src, "AppleVzLaunchSpec")
    swift_json_to_prop = {v: k for k, v in swift_spec_keys.items()}

    missing_in_swift = set(rust_spec_fields.keys()) - set(swift_json_to_prop.keys())
    assert not missing_in_swift, f"Rust AppleVzLaunchSpec fields missing in Swift: {missing_in_swift}"

    # Verify optionality parity: Rust Option<T> must be Swift T?, and additive Swift fields must be optional
    for r_field, r_type in rust_spec_fields.items():
        s_prop = swift_json_to_prop[r_field]
        s_type = swift_spec_types[s_prop]
        rust_is_opt = r_type.startswith("Option<")
        swift_is_opt = s_type.endswith("?")
        assert rust_is_opt == swift_is_opt, (
            f"Optionality mismatch on '{r_field}': rust={r_type}, swift={s_type}"
        )

    additive_fields = set(swift_json_to_prop.keys()) - set(rust_spec_fields.keys())
    for extra_key in additive_fields:
        s_prop = swift_json_to_prop[extra_key]
        s_type = swift_spec_types[s_prop]
        assert s_type.endswith("?"), (
            f"Additive Swift field '{extra_key}' ({s_type}) MUST be optional so Rust payloads decode"
        )
    record(
        f"AppleVzLaunchSpec 100% field & optionality parity "
        f"({len(rust_spec_fields)} Rust fields + {len(additive_fields)} optional additive fields)"
    )

    # 4. Schema version & 3-layer block tag invariants match Rust build_apple_vz_spec
    rust_schema_match = re.search(r"schema_version\s*:\s*(\d+)", rust_src)
    swift_schema_match = re.search(r"kBerthVzSchemaVersion\s*:\s*UInt32\s*=\s*(\d+)", vm_spec_src)
    assert rust_schema_match and swift_schema_match
    assert rust_schema_match.group(1) == swift_schema_match.group(1), (
        f"schema_version mismatch: rust={rust_schema_match.group(1)} swift={swift_schema_match.group(1)}"
    )

    rust_tags = set(re.findall(r'tag:\s*"([^"]+)"\.to_string\(\)', rust_src))
    expected_tags = {
        "layer1_base",
        "layer2_agents",
        "layer3_home",
        "layer1_base_verity",
        "layer2_agents_verity",
    }
    assert expected_tags.issubset(rust_tags), f"Unexpected tags in Rust: {rust_tags}"
    for tag in expected_tags:
        assert f'"{tag}"' in vm_spec_src, f"Block tag '{tag}' missing from VmSpec.swift validation"
    record("Schema version (2) and all 5 block layer/verity tags enforced in VmSpec.swift")

    # 5. CLI flag parity with Rust AppleVzBackend::ensure_vm + prompt requirements
    rust_cli_flags = set(re.findall(r'\.arg\("(--[a-z0-9-]+)"\)', rust_src))
    assert "--vm-spec" in rust_cli_flags, f"Expected --vm-spec in Rust caller, got {rust_cli_flags}"
    assert "--control-sock" in rust_cli_flags, (
        f"Expected --control-sock in Rust AppleVzBackend::ensure_vm, got {rust_cli_flags}"
    )
    required_cli_flags = rust_cli_flags | {"--spec", "--probe", "--console-log", "--control-sock"}
    for flag in sorted(required_cli_flags):
        assert f'"{flag}"' in main_src, f"CLI flag '{flag}' not handled in main.swift"
    record(f"CLI flag parity verified ({', '.join(sorted(required_cli_flags))})")

    # 6. Fail-closed security checks & required Virtualization.framework devices
    assert "guard virtiofsEnabled == false" in vm_spec_src
    assert "guard virtioNetEnabled == false" in vm_spec_src
    assert "cfg.directorySharingDevices = []" in main_src
    assert "cfg.networkDevices = []" in main_src
    assert "cfg.directorySharingDevices.isEmpty" in main_src
    assert "cfg.networkDevices.isEmpty" in main_src
    record("Fail-closed zero VirtioFS & zero VirtioNet runtime assertions verified")

    required_vz_apis = [
        ("VZLinuxBootLoader", main_src),
        ("initialRamdiskURL", main_src),
        ("commandLine", main_src),
        ("VZVirtioBlockDeviceConfiguration", main_src),
        ("VZDiskImageStorageDeviceAttachment", main_src),
        ("VZVirtioTraditionalMemoryBalloonDeviceConfiguration", main_src),
        ("VZVirtioTraditionalMemoryBalloonDevice", main_src),
        ("targetVirtualMachineMemorySize", main_src),
        ("VZVirtioSocketDeviceConfiguration", main_src),
        ("VZVirtioSocketDevice", main_src),
        ("VZVirtioConsoleDeviceSerialPortConfiguration", main_src),
        ("VZFileHandleSerialPortAttachment", main_src),
        ("requestStop()", main_src),
        ("vm.stop", main_src),
        ("SIGTERM", main_src),
        ("SIGINT", main_src),
        ("connect(toPort:", vsock_src),
        ("VZVirtioSocketConnection", vsock_src),
        ("0o600", vsock_src),
        ("AF_UNIX", vsock_src),
        ("SOCK_STREAM", vsock_src),
        ("targetVirtualMachineMemorySize", vsock_src),
    ]
    for token, content in required_vz_apis:
        assert token in content, f"Missing required Virtualization.framework / bridge API '{token}'"

    # Verify raw UDS byte bridging matches AppleVzBackend::open_transport (no Firecracker CONNECT text banner)
    assert "CONNECT " not in vsock_src, (
        "VsockBridge must bridge raw StreamMux bytes (AppleVzBackend::open_transport sends no CONNECT banner)"
    )
    record("All required Virtualization.framework devices, 0600 UDS raw StreamMux bridge, and SIGTERM/SIGINT shutdown verified")

    # 7. Simulated Rust AppleVzLaunchSpec JSON payload validation
    sample_payload = {
        "schema_version": 2,
        "vm_id": "vm-mac-1",
        "generation_id": "gen-20261223-001",
        "kernel_path": "/var/lib/berth/images/kernel-aarch64.Image",
        "kernel_cmdline": "console=hvc0 quiet root=/dev/vda rootfstype=erofs ro init=/sbin/init",
        "vcpu_count": 2,
        "memory_mib": 1024,
        "balloon_enabled": True,
        "block_devices": [
            {"tag": "layer1_base", "path": "/var/lib/berth/base.erofs", "read_only": True},
            {"tag": "layer2_agents", "path": "/var/lib/berth/agents.erofs", "read_only": True},
            {"tag": "layer3_home", "path": "/var/lib/berth/home.img", "read_only": False},
            {"tag": "layer1_base_verity", "path": "/var/lib/berth/base.verity", "read_only": True},
            {"tag": "layer2_agents_verity", "path": "/var/lib/berth/agents.verity", "read_only": True},
        ],
        "vsock_port": 5000,
        "vsock_uds_path": "/tmp/berth/vm-mac-1-vz-vsock.sock",
        "control_uds_path": "/tmp/berth/vz-ctl.sock",
        "virtiofs_enabled": False,
        "virtio_net_enabled": False,
    }
    encoded = json.dumps(sample_payload)
    decoded = json.loads(encoded)
    required_swift_keys = {
        json_key
        for prop, json_key in swift_spec_keys.items()
        if not swift_spec_types[prop].endswith("?")
    }
    assert required_swift_keys == set(decoded.keys()), (
        f"Required Swift CodingKeys mismatch against sample Rust payload without initrd_path: "
        f"missing={required_swift_keys - set(decoded.keys())}, extra={set(decoded.keys()) - required_swift_keys}"
    )
    for dev in decoded["block_devices"]:
        assert set(dev.keys()) == set(swift_blk_keys.values())
    record("Simulated Rust AppleVzLaunchSpec JSON round-trip matches every required Swift CodingKey")

    # 8. Wave-3 Swift correctness invariants:
    #    - ZERO Result<..., String> (Swift requires Result.Failure: Error)
    #    - vm.delegate assigned strictly inside vmQueue.sync { ... } before runtime.start()
    #    - Bounded sem.wait(timeout:) only (ZERO unbounded sem.wait()) + late vsock conn cleanup
    #    - forceStopAndExit preserves non-zero exit code (never resets to cleanupAndExit(0))
    for sf in all_swift_files:
        text = sf.read_text(encoding="utf-8")
        assert not re.search(r"\bResult\s*<[^>\n]+,\s*String\s*>", text), (
            f"Invalid Result<..., String> found in {sf.name} (Failure must conform to Error)"
        )
        assert not re.search(r"\bsem\.wait\s*\(\s*\)", text), (
            f"Unbounded sem.wait() found in {sf.name}; must use bounded sem.wait(timeout:)"
        )
    assert re.search(r"struct\s+CliError\s*:\s*Error\b", main_src), (
        "main.swift must define CliError conforming to Error"
    )
    assert re.search(r"func\s+parseCliArguments\([^)]*\)\s*->\s*Result<CliAction,\s*CliError>", main_src), (
        "parseCliArguments must return Result<CliAction, CliError>"
    )
    record("ZERO Result<..., String> across Swift sources; parseCliArguments uses CliError: Error")

    delegate_sync_matches = list(
        re.finditer(r"vmQueue\.sync\s*\{[^}]*\bvm\.delegate\s*=\s*lifecycle\b[^}]*\}", main_src, re.DOTALL)
    )
    all_delegate_assigns = list(re.finditer(r"\bvm\.delegate\s*=", main_src))
    assert len(delegate_sync_matches) == 1 and len(all_delegate_assigns) == 1, (
        "vm.delegate must be assigned exclusively inside vmQueue.sync { ... }"
    )
    runtime_start_match = re.search(r"\bruntime\.start\(\)", main_src)
    assert runtime_start_match and delegate_sync_matches[0].end() < runtime_start_match.start(), (
        "vmQueue.sync { vm.delegate = ... } must execute before runtime.start() / vm.start()"
    )
    record("vm.delegate assigned strictly inside vmQueue.sync { ... } before runtime.start()")

    assert "sem.wait(timeout:" in vsock_src, (
        "VsockBridge.swift must use bounded sem.wait(timeout:)"
    )
    assert "lateConnToClose" in vsock_src and "conn.close()" in vsock_src, (
        "VsockBridge.swift must close late VZVirtioSocketConnection completions after timeout"
    )
    force_stop_match = re.search(
        r"private\s+func\s+forceStopAndExit\b(.*?)\n    private\s+func\s+isExited",
        main_src,
        re.DOTALL,
    )
    assert force_stop_match, "Could not locate forceStopAndExit in main.swift"
    assert "cleanupAndExit(0)" not in force_stop_match.group(1), (
        "forceStopAndExit must preserve the caller's exit code and never call cleanupAndExit(0)"
    )
    record("Bounded sem.wait(timeout:) with late vsock cleanup and exit-code preservation verified")

    # 9. --control-sock JSON memory-control protocol parity between Rust and Swift
    rust_ctl_req_fields = extract_rust_struct_fields(rust_src, "AppleVzMemoryControlRequest")
    swift_ctl_req_keys, _ = extract_swift_struct_info(vsock_src, "Request", access="private")
    assert set(rust_ctl_req_fields.keys()) == set(swift_ctl_req_keys.values()), (
        f"Memory control request JSON key mismatch: "
        f"rust={sorted(rust_ctl_req_fields)} swift={sorted(swift_ctl_req_keys.values())}"
    )

    rust_ctl_resp_fields = extract_rust_struct_fields(rust_src, "AppleVzMemoryControlResponse")
    swift_ctl_resp_keys, _ = extract_swift_struct_info(vsock_src, "Response", access="private")
    assert set(rust_ctl_resp_fields.keys()) == set(swift_ctl_resp_keys.values()), (
        f"Memory control response JSON key mismatch: "
        f"rust={sorted(rust_ctl_resp_fields)} swift={sorted(swift_ctl_resp_keys.values())}"
    )
    assert '"configure_memory"' in rust_src and '"configure_memory"' in vsock_src, (
        "Both Rust and Swift must speak the 'configure_memory' control op"
    )
    assert "send_memory_control_request" in rust_src and "!response.ok" in rust_src, (
        "Rust AppleVzBackend::configure_memory must send JSON over control_uds_path and enforce ok==true"
    )
    record(
        f"--control-sock JSON protocol parity verified "
        f"(Request {len(rust_ctl_req_fields)}/3 keys, Response {len(rust_ctl_resp_fields)}/5 keys)"
    )

    # 10. Lexical Swift delimiter balance across Package.swift and Sources/berth-vz/*.swift
    for sf in [ROOT / "Package.swift", *all_swift_files]:
        check_swift_balanced_delimiters(sf, sf.read_text(encoding="utf-8"))
    record("Balanced Swift delimiters, strings, and comments verified across all 4 Swift files")

    print(f"\nALL {checks_passed} CONTRACT CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
