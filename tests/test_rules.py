"""
 Copyright (C) 2023  RedNaga. https://rednaga.io
 All rights reserved. Contact: rednaga@protonmail.com


 This file is part of APKiD


 Commercial License Usage
 ------------------------
 Licensees holding valid commercial APKiD licenses may use this file
 in accordance with the commercial license agreement provided with the
 Software or, alternatively, in accordance with the terms contained in
 a written agreement between you and RedNaga.


 GNU General Public License Usage
 --------------------------------
 Alternatively, this file may be used under the terms of the GNU General
 Public License version 3.0 as published by the Free Software Foundation
 and appearing in the file LICENSE.GPL included in the packaging of this
 file. Please visit http://www.gnu.org/copyleft/gpl.html and review the
 information to ensure the GNU General Public License version 3.0
 requirements will be met.
"""

import struct
import warnings


def test_rules_compile(rules_manager):
    rules = rules_manager.compile()
    assert rules


def test_lint_rules(rules_manager):
    for r in rules_manager.compile():
        if len(r.tags) == 0:
            warnings.warn(f"rule has no tags: {r.identifier}", stacklevel=0)

        try:
            meta = dict(r.metadata)
        except Exception:
            meta = getattr(r, 'meta', {})

        if 'description' not in meta:
            warnings.warn(f"rule has no description: {r.identifier}", stacklevel=0)

        if ('packer' in r.tags or 'protector' in r.tags or 'obfuscator' in r.tags) \
                and 'sample' not in meta:
            warnings.warn(f"rule has no reference sample: {r.identifier}", stacklevel=0)


def test_xopprotector_assets_and_shell(rules_manager):
    rules = rules_manager.compile()

    def matches(data):
        return any(r.identifier == "xopprotector" for r in rules.scan(data).matching_rules)

    apk = b"PK" + b"AndroidManifest.xml\x00" * 2
    assets = b"assets/protector/config.json\x00assets/protector/dexes.zip\x00assets/protector/code.bin\x00"
    assert matches(apk + assets)
    assert not matches(apk + assets.removesuffix(b"assets/protector/code.bin\x00"))

    for package in (b"com/yqsh/protector/shell", b"com/oursapp/protector/shell", b"org/example"):
        dex = b"dex\n035\x00" + bytes(104)
        for name in (b"ProxyApplication", b"ProxyComponentFactory"):
            descriptor = b"L" + package + b"/" + name + b";"
            dex += bytes([len(descriptor)]) + descriptor + b"\x00"
        assert not matches(dex)  # DPT Shell also uses both class names.
        assert matches(dex + assets)


def test_xopprotector_and_dpt_shell_elf(rules_manager):
    rules = rules_manager.compile()
    # Minimal ELF64 with a section name table and an empty .bitcode section.
    names = b"\x00.shstrtab\x00.bitcode\x00"
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62, 1,
                         0, 0, 64, 0, 64, 0, 0, 64, 3, 1)
    table = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 256, len(names), 0, 0, 1, 0)
    section = struct.pack("<IIQQQQIIQQ", names.index(b".bitcode"), 1, 0, 0, 0, 0, 0, 0, 1, 0)
    elf = header + bytes(64) + table + section + names

    def matches(data):
        return {r.identifier for r in rules.scan(elf + data).matching_rules
                if r.identifier in ("dpt_shell", "xopprotector")}

    shared = b"\x00bytehook_tag\x00"
    runtime = b"dexes.zip PDX1 decrypt failed\x00PVM2 bad scratch_extra %u\x00"
    assert matches(shared) == {"dpt_shell"}
    assert matches(b"\x00libdpt.so\x00") == {"dpt_shell"}
    assert matches(shared + runtime) == {"xopprotector"}
    assert matches(b"dexes.zip PDX1 decrypt failed\x00") == set()


def _minimal_elf():
    names = b"\x00.shstrtab\x00.bitcode\x00"
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62, 1,
                         0, 0, 64, 0, 64, 0, 0, 64, 3, 1)
    table = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 256, len(names), 0, 0, 1, 0)
    section = struct.pack("<IIQQQQIIQQ", names.index(b".bitcode"), 1, 0, 0, 0, 0, 0, 0, 1, 0)
    return header + bytes(64) + table + section + names


def test_jiagu_loader_markers_are_independent_of_names(rules_manager):
    rules = rules_manager.compile()
    markers = [b"libjgdtc.so", b"jiagu_x86", b"ChangeTopApplication", b"strEntryApplication"]

    def matches(data):
        return "jiagu" in {r.identifier for r in rules.scan(data).matching_rules}

    dex = b"dex\n035\x00" + bytes(104)
    dex += b"Lorg/example/RenamedApplication;\x00"
    dex += b"".join(bytes([len(marker)]) + marker + b"\x00" for marker in markers)
    assert matches(dex)
    assert not matches(dex.replace(markers[0], b"libother.so"))


def test_jiagu_native_markers_are_independent_of_names(rules_manager):
    rules = rules_manager.compile()
    elf = _minimal_elf()
    markers = [b"JIAGU_APP_NAME", b"JIAGU_SO_BASE_NAME",
               b"JIAGU_ENCRYPTED_DEX_NAME", b"JIAGU_HASH_FILE_NAME"]

    def matches(data):
        return "jiagu_native" in {r.identifier for r in rules.scan(data).matching_rules}

    assert matches(elf + b"\x00".join(markers))
    assert not matches(elf + b"\x00".join(markers[:-1]))
    # Preserve the older signature that also requires these library strings.
    assert matches(elf + b"\x00".join([b"libz.so", b"uncompress", b"libjiagu", markers[0]]))
    assert not matches(elf + b"\x00".join([b"libz.so", b"uncompress", markers[0]]))


def test_frezrik_jiagu_elf(rules_manager):
    rules = rules_manager.compile()
    elf = _minimal_elf()
    core = (b"jiagu native registration failed\x00g_sdk_int Update cookie failed\x00"
            b"vm.dex\x00vm.odex\x00")
    extra = b"ANONYMOUS mmap failed"

    def matches(data):
        return {r.identifier: dict(r.metadata) for r in rules.scan(data).matching_rules
                if r.identifier in ("jiagu_native", "frezrik_jiagu")}

    for marker in (extra, b"Elements size:%d, dex File size: %d"):
        hits = matches(elf + core + marker)
        assert set(hits) == {"frezrik_jiagu"}
        assert hits["frezrik_jiagu"]["description"] == "Frezrik Jiagu"
        assert hits["frezrik_jiagu"]["url"] == "https://github.com/Frezrik/Jiagu/"

    assert not matches(elf + core)
    assert not matches(elf + core.replace(b"vm.odex", b"other") + extra)
    assert not matches(core + extra)
