from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import json
import re
import struct
from typing import Iterable

from .external_tools import run_external_analysis


PE_MACHINE_TYPES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0x01C0: "arm",
    0xAA64: "arm64",
}

ELF_MACHINE_TYPES = {
    0x03: "x86",
    0x3E: "x86_64",
    0x28: "arm",
    0xB7: "arm64",
}

MACHO_CPU_TYPES = {
    0x00000007: "x86",
    0x01000007: "x86_64",
    0x0000000C: "arm",
    0x0100000C: "arm64",
}

MACHO_FILE_TYPES = {
    0x2: "executable",
    0x6: "dylib",
    0x8: "bundle",
}

PE_DLL_FLAGS = {
    "ASLR": 0x0040,
    "HIGH_ENTROPY_VA": 0x0020,
    "DEP_NX": 0x0100,
    "NO_SEH": 0x0400,
    "CFG": 0x4000,
}

RISKY_SYMBOLS = {
    "strcpy": ("high", "Unbounded copy primitive"),
    "strcat": ("high", "Unbounded concatenation primitive"),
    "sprintf": ("high", "Format sink without explicit bounds"),
    "vsprintf": ("high", "Format sink without explicit bounds"),
    "gets": ("high", "Removed unsafe input function"),
    "scanf": ("medium", "Input sink that often needs width limits"),
    "sscanf": ("medium", "Parsing sink that often needs width limits"),
    "memcpy": ("medium", "Copy sink worth reviewing for size control"),
    "system": ("medium", "Command execution primitive"),
    "popen": ("medium", "Command execution primitive"),
    "CreateProcessA": ("medium", "Process creation primitive"),
    "CreateProcessW": ("medium", "Process creation primitive"),
    "WinExec": ("medium", "Legacy process launch primitive"),
    "LoadLibraryA": ("low", "Dynamic library loading"),
    "LoadLibraryW": ("low", "Dynamic library loading"),
    "dlopen": ("low", "Dynamic library loading"),
    "mprotect": ("medium", "Memory protection changes"),
    "VirtualProtect": ("medium", "Memory protection changes"),
    "VirtualAlloc": ("low", "Executable memory may merit review"),
}


@dataclass(slots=True)
class Finding:
    severity: str
    title: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "title": self.title, "detail": self.detail}


@dataclass(slots=True)
class Report:
    path: str
    file_type: str
    architecture: str
    bitness: int | None
    metadata: dict[str, object] = field(default_factory=dict)
    mitigations: dict[str, bool | str] = field(default_factory=dict)
    imports_or_symbols: list[str] = field(default_factory=list)
    suspicious_strings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    external_reports: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "file_type": self.file_type,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "metadata": self.metadata,
            "mitigations": self.mitigations,
            "imports_or_symbols": self.imports_or_symbols,
            "suspicious_strings": self.suspicious_strings,
            "external_reports": self.external_reports,
            "findings": [item.to_dict() for item in self.findings],
        }

    def to_text(self) -> str:
        lines = [
            f"File: {self.path}",
            f"Type: {self.file_type}",
            f"Architecture: {self.architecture}",
        ]
        if self.bitness is not None:
            lines.append(f"Bitness: {self.bitness}")
        if self.metadata:
            lines.append("")
            lines.append("Metadata")
            for key, value in self.metadata.items():
                lines.append(f"  {key}: {value}")
        if self.mitigations:
            lines.append("")
            lines.append("Mitigations")
            for key, value in self.mitigations.items():
                lines.append(f"  {key}: {value}")
        if self.imports_or_symbols:
            lines.append("")
            lines.append("Imports/Symbols")
            for item in self.imports_or_symbols[:30]:
                lines.append(f"  {item}")
            if len(self.imports_or_symbols) > 30:
                lines.append(f"  ... ({len(self.imports_or_symbols) - 30} more)")
        if self.suspicious_strings:
            lines.append("")
            lines.append("Suspicious Strings")
            for item in self.suspicious_strings[:20]:
                lines.append(f"  {item}")
            if len(self.suspicious_strings) > 20:
                lines.append(f"  ... ({len(self.suspicious_strings) - 20} more)")
        if self.external_reports:
            lines.append("")
            lines.append("External Analysis")
            for tool_name, payload in self.external_reports.items():
                lines.append(f"  {tool_name}: {payload}")
        lines.append("")
        lines.append("Findings")
        if self.findings:
            for finding in self.findings:
                lines.append(f"  [{finding.severity}] {finding.title}: {finding.detail}")
        else:
            lines.append("  No findings.")
        return "\n".join(lines)


def analyze_file(path: str | Path, min_string_length: int = 5, external_tool: str = "none") -> Report:
    file_path = Path(path)
    data = file_path.read_bytes()
    if data.startswith(b"MZ"):
        report = _analyze_pe(file_path, data)
    elif data.startswith(b"\x7fELF"):
        report = _analyze_elf(file_path, data)
    elif data[:4] in {
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
    }:
        report = _analyze_macho(file_path, data)
    else:
        report = Report(
            path=str(file_path),
            file_type="unknown",
            architecture="unknown",
            bitness=None,
        )
        report.findings.append(
            Finding("low", "Unsupported format", "Only PE and ELF are parsed structurally.")
        )
    _scan_strings_and_sinks(report, data, min_string_length=min_string_length)
    if external_tool != "none":
        report.external_reports = run_external_analysis(file_path, external_tool=external_tool)
    _dedupe_findings(report)
    return report


def _analyze_pe(path: Path, data: bytes) -> Report:
    if len(data) < 0x40:
        raise ValueError("PE file is truncated before DOS header completes.")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 0x18 >= len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature.")

    coff_offset = pe_offset + 4
    machine, number_of_sections, _, _, _, size_of_optional_header, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_offset
    )
    optional_offset = coff_offset + 20
    optional_magic = struct.unpack_from("<H", data, optional_offset)[0]
    is_pe32_plus = optional_magic == 0x20B
    bitness = 64 if is_pe32_plus else 32

    if is_pe32_plus:
        image_base = struct.unpack_from("<Q", data, optional_offset + 24)[0]
        subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
        dll_characteristics = struct.unpack_from("<H", data, optional_offset + 70)[0]
        number_of_rva_and_sizes = struct.unpack_from("<I", data, optional_offset + 108)[0]
        data_directory_offset = optional_offset + 112
    else:
        image_base = struct.unpack_from("<I", data, optional_offset + 28)[0]
        subsystem = struct.unpack_from("<H", data, optional_offset + 68)[0]
        dll_characteristics = struct.unpack_from("<H", data, optional_offset + 70)[0]
        number_of_rva_and_sizes = struct.unpack_from("<I", data, optional_offset + 92)[0]
        data_directory_offset = optional_offset + 96

    sections = _parse_pe_sections(data, optional_offset, size_of_optional_header, number_of_sections)
    imports = []
    if number_of_rva_and_sizes >= 2:
        import_rva, import_size = struct.unpack_from("<II", data, data_directory_offset + 8)
        if import_rva and import_size:
            imports = _parse_pe_imports(data, sections, import_rva, is_pe32_plus=is_pe32_plus)

    mitigations = {
        "ASLR": bool(dll_characteristics & PE_DLL_FLAGS["ASLR"]),
        "HighEntropyVA": bool(dll_characteristics & PE_DLL_FLAGS["HIGH_ENTROPY_VA"]),
        "DEP/NX": bool(dll_characteristics & PE_DLL_FLAGS["DEP_NX"]),
        "CFG": bool(dll_characteristics & PE_DLL_FLAGS["CFG"]),
        "SafeSEH/NoSEH": bool(dll_characteristics & PE_DLL_FLAGS["NO_SEH"]),
    }

    report = Report(
        path=str(path),
        file_type="PE32+" if is_pe32_plus else "PE32",
        architecture=PE_MACHINE_TYPES.get(machine, hex(machine)),
        bitness=bitness,
        metadata={
            "ImageBase": hex(image_base),
            "Sections": number_of_sections,
            "Subsystem": subsystem,
            "Characteristics": hex(characteristics),
        },
        mitigations=mitigations,
        imports_or_symbols=imports,
    )

    for key, enabled in mitigations.items():
        if not enabled:
            severity = "medium" if key in {"ASLR", "DEP/NX", "CFG"} else "low"
            report.findings.append(Finding(severity, f"Missing {key}", f"{key} is not advertised in PE headers."))

    _flag_risky_symbols(report, imports, "import")
    return report


def _parse_pe_sections(data: bytes, optional_offset: int, size_of_optional_header: int, number_of_sections: int) -> list[dict[str, int]]:
    sections_offset = optional_offset + size_of_optional_header
    sections = []
    for index in range(number_of_sections):
        section_offset = sections_offset + index * 40
        if section_offset + 40 > len(data):
            break
        name = data[section_offset:section_offset + 8].rstrip(b"\x00").decode("ascii", errors="ignore")
        virtual_size, virtual_address, size_of_raw_data, pointer_to_raw_data = struct.unpack_from(
            "<IIII", data, section_offset + 8
        )
        sections.append(
            {
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "size_of_raw_data": size_of_raw_data,
                "pointer_to_raw_data": pointer_to_raw_data,
            }
        )
    return sections


def _rva_to_file_offset(sections: list[dict[str, int]], rva: int) -> int | None:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["size_of_raw_data"])
        end = start + span
        if start <= rva < end:
            return section["pointer_to_raw_data"] + (rva - start)
    return None


def _parse_pe_imports(
    data: bytes, sections: list[dict[str, int]], import_rva: int, *, is_pe32_plus: bool
) -> list[str]:
    imports = []
    descriptor_offset = _rva_to_file_offset(sections, import_rva)
    if descriptor_offset is None:
        return imports
    while descriptor_offset + 20 <= len(data):
        original_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, descriptor_offset)
        if (original_first_thunk, name_rva, first_thunk) == (0, 0, 0):
            break
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = _rva_to_file_offset(sections, thunk_rva)
        if thunk_offset is None:
            break
        ordinal_mask = 0x8000000000000000 if is_pe32_plus else 0x80000000
        step = 8 if is_pe32_plus else 4
        while thunk_offset + step <= len(data):
            thunk_value = struct.unpack_from("<Q" if is_pe32_plus else "<I", data, thunk_offset)[0]
            if thunk_value == 0:
                break
            if thunk_value & ordinal_mask:
                thunk_offset += step
                continue
            hint_name_offset = _rva_to_file_offset(sections, thunk_value)
            if hint_name_offset is None or hint_name_offset + 2 > len(data):
                break
            symbol = _read_c_string(data, hint_name_offset + 2)
            if symbol:
                imports.append(symbol)
            thunk_offset += step
        descriptor_offset += 20
    return sorted(set(imports))


def _analyze_elf(path: Path, data: bytes) -> Report:
    if len(data) < 0x34:
        raise ValueError("ELF file is truncated.")
    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        raise ValueError("Only little-endian ELF files are supported.")
    is_64 = ei_class == 2
    bitness = 64 if is_64 else 32
    if is_64:
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    else:
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        e_phoff = struct.unpack_from("<I", data, 28)[0]
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)

    phdrs = _parse_elf_program_headers(data, is_64, e_phoff, e_phentsize, e_phnum)
    sections, section_names = _parse_elf_sections(data, is_64, e_shoff, e_shentsize, e_shnum, e_shstrndx)
    symbols = _parse_elf_dyn_symbols(data, is_64, sections, section_names)

    has_gnu_stack = False
    gnu_stack_exec = False
    relro = "none"
    for phdr in phdrs:
        if phdr["type"] == 0x6474E551:
            has_gnu_stack = True
            gnu_stack_exec = bool(phdr["flags"] & 0x1)
        elif phdr["type"] == 0x6474E552:
            relro = "partial"

    has_bind_now = _elf_has_bind_now(data, is_64, sections, section_names)
    if relro == "partial" and has_bind_now:
        relro = "full"

    mitigations = {
        "PIE": e_type == 3,
        "NX": has_gnu_stack and not gnu_stack_exec,
        "RELRO": relro,
        "CanaryHeuristic": "__stack_chk_fail" in symbols or "__intel_security_cookie" in symbols,
    }

    report = Report(
        path=str(path),
        file_type="ELF",
        architecture=ELF_MACHINE_TYPES.get(e_machine, hex(e_machine)),
        bitness=bitness,
        metadata={
            "ELFType": e_type,
            "ProgramHeaders": len(phdrs),
            "SectionHeaders": len(sections),
        },
        mitigations=mitigations,
        imports_or_symbols=symbols,
    )

    if not mitigations["PIE"]:
        report.findings.append(Finding("medium", "Missing PIE", "ELF type is not ET_DYN."))
    if not mitigations["NX"]:
        report.findings.append(Finding("medium", "Missing NX", "GNU_STACK is executable or absent."))
    if mitigations["RELRO"] == "none":
        report.findings.append(Finding("medium", "Missing RELRO", "No RELRO program header found."))
    if not mitigations["CanaryHeuristic"]:
        report.findings.append(Finding("low", "Missing stack canary heuristic", "No canary-related symbol observed."))

    _flag_risky_symbols(report, symbols, "symbol")
    return report


def _analyze_macho(path: Path, data: bytes) -> Report:
    magic = data[:4]
    if magic in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}:
        return _analyze_macho_fat(path, data, magic)

    endian = "<" if magic in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"} else ">"
    is_64 = magic in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}
    header_fmt = f"{endian}IiiIIII"
    header_size = struct.calcsize(header_fmt) + (4 if is_64 else 0)
    if len(data) < header_size:
        raise ValueError("Mach-O file is truncated.")

    _, cpu_type, _, file_type, ncmds, sizeofcmds, flags = struct.unpack_from(header_fmt, data, 0)
    offset = 32 if is_64 else 28
    imports: list[str] = []
    dylibs: list[str] = []
    has_code_signature = False
    encrypted = False

    for _ in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            break
        if cmd in {0xC, 0xD, 0x18 | 0x80000000}:
            name_offset = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
            name_start = offset + name_offset
            dylib_name = _read_c_string(data, name_start)
            if dylib_name:
                dylibs.append(dylib_name)
        elif cmd == 0x1 or cmd == 0x19:
            nsects = struct.unpack_from(f"{endian}I", data, offset + (68 if cmd == 0x19 else 52))[0]
            sect_offset = offset + (72 if cmd == 0x19 else 56)
            sect_size = 80 if cmd == 0x19 else 68
            for _ in range(nsects):
                if sect_offset + sect_size > len(data):
                    break
                sectname = data[sect_offset:sect_offset + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if sectname == "__cstring":
                    if cmd == 0x19:
                        size = struct.unpack_from(f"{endian}Q", data, sect_offset + 40)[0]
                        fileoff = struct.unpack_from(f"{endian}I", data, sect_offset + 48)[0]
                    else:
                        size = struct.unpack_from(f"{endian}I", data, sect_offset + 36)[0]
                        fileoff = struct.unpack_from(f"{endian}I", data, sect_offset + 40)[0]
                    cstring_blob = data[fileoff:fileoff + size]
                    imports.extend(_extract_ascii_strings(cstring_blob, 3))
                sect_offset += sect_size
        elif cmd == 0x1D:
            has_code_signature = True
        elif cmd in {0x21, 0x2C}:
            cryptid = struct.unpack_from(f"{endian}I", data, offset + 16)[0]
            encrypted = encrypted or bool(cryptid)
        offset += cmdsize

    symbols = sorted(set(imports + dylibs))
    mitigations = {
        "PIE": bool(flags & 0x00200000),
        "CodeSignature": has_code_signature,
        "Encrypted": encrypted,
        "CanaryHeuristic": "__stack_chk_fail" in symbols,
    }
    report = Report(
        path=str(path),
        file_type="Mach-O",
        architecture=MACHO_CPU_TYPES.get(cpu_type & 0xFFFFFFFF, hex(cpu_type)),
        bitness=64 if is_64 else 32,
        metadata={
            "MachOType": MACHO_FILE_TYPES.get(file_type, hex(file_type)),
            "LoadCommands": ncmds,
            "CommandBytes": sizeofcmds,
            "Flags": hex(flags),
        },
        mitigations=mitigations,
        imports_or_symbols=symbols,
    )
    if not mitigations["PIE"]:
        report.findings.append(Finding("medium", "Missing PIE", "Mach-O header does not advertise MH_PIE."))
    if not mitigations["CodeSignature"]:
        report.findings.append(Finding("low", "Missing code signature", "No LC_CODE_SIGNATURE load command found."))
    if not mitigations["CanaryHeuristic"]:
        report.findings.append(Finding("low", "Missing stack canary heuristic", "No canary-related symbol observed."))
    _flag_risky_symbols(report, symbols, "symbol")
    return report


def _analyze_macho_fat(path: Path, data: bytes, magic: bytes) -> Report:
    endian = ">" if magic == b"\xca\xfe\xba\xbe" else "<"
    _, nfat_arch = struct.unpack_from(f"{endian}II", data, 0)
    arch_names: list[str] = []
    offset = 8
    arch_struct_size = 20 if magic == b"\xca\xfe\xba\xbe" else 32
    for _ in range(nfat_arch):
        if offset + arch_struct_size > len(data):
            break
        cpu_type = struct.unpack_from(f"{endian}I", data, offset)[0]
        arch_names.append(MACHO_CPU_TYPES.get(cpu_type, hex(cpu_type)))
        offset += arch_struct_size
    report = Report(
        path=str(path),
        file_type="Mach-O Fat",
        architecture=", ".join(sorted(set(arch_names))) or "unknown",
        bitness=None,
        metadata={"Architectures": arch_names, "Slices": len(arch_names)},
    )
    report.findings.append(
        Finding("low", "Fat Mach-O container", "Parsed universal container header only; per-slice analysis is not expanded yet.")
    )
    return report


def _parse_elf_program_headers(data: bytes, is_64: bool, phoff: int, phentsize: int, phnum: int) -> list[dict[str, int]]:
    headers = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + phentsize > len(data):
            break
        if is_64:
            p_type, p_flags = struct.unpack_from("<II", data, offset)
        else:
            p_type = struct.unpack_from("<I", data, offset)[0]
            p_flags = struct.unpack_from("<I", data, offset + 24)[0]
        headers.append({"type": p_type, "flags": p_flags})
    return headers


def _parse_elf_sections(
    data: bytes, is_64: bool, shoff: int, shentsize: int, shnum: int, shstrndx: int
) -> tuple[list[dict[str, int]], list[str]]:
    sections = []
    for index in range(shnum):
        offset = shoff + index * shentsize
        if offset + shentsize > len(data):
            break
        if is_64:
            sh_name, sh_type = struct.unpack_from("<II", data, offset)
            sh_offset = struct.unpack_from("<Q", data, offset + 24)[0]
            sh_size = struct.unpack_from("<Q", data, offset + 32)[0]
            sh_link = struct.unpack_from("<I", data, offset + 40)[0]
            sh_entsize = struct.unpack_from("<Q", data, offset + 56)[0]
        else:
            sh_name, sh_type = struct.unpack_from("<II", data, offset)
            sh_offset = struct.unpack_from("<I", data, offset + 16)[0]
            sh_size = struct.unpack_from("<I", data, offset + 20)[0]
            sh_link = struct.unpack_from("<I", data, offset + 24)[0]
            sh_entsize = struct.unpack_from("<I", data, offset + 36)[0]
        sections.append(
            {
                "name_offset": sh_name,
                "type": sh_type,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    names = [""] * len(sections)
    if 0 <= shstrndx < len(sections):
        blob = _section_blob(data, sections[shstrndx])
        for index, section in enumerate(sections):
            names[index] = _read_c_string(blob, section["name_offset"])
    return sections, names


def _parse_elf_dyn_symbols(data: bytes, is_64: bool, sections: list[dict[str, int]], section_names: list[str]) -> list[str]:
    symbols: list[str] = []
    for index, section in enumerate(sections):
        if section_names[index] not in {".dynsym", ".symtab"}:
            continue
        strtab_index = section["link"]
        if not (0 <= strtab_index < len(sections)):
            continue
        strtab = _section_blob(data, sections[strtab_index])
        blob = _section_blob(data, section)
        entsize = section["entsize"] or (24 if is_64 else 16)
        for offset in range(0, len(blob), entsize):
            if offset + entsize > len(blob):
                break
            st_name = struct.unpack_from("<I", blob, offset)[0]
            if st_name == 0:
                continue
            name = _read_c_string(strtab, st_name)
            if name:
                symbols.append(name)
    return sorted(set(symbols))


def _iter_section_blobs(data: bytes, sections: list[dict[str, int]], section_names: list[str]) -> Iterable[tuple[str, bytes]]:
    for section, name in zip(sections, section_names):
        yield name, _section_blob(data, section)


def _elf_has_bind_now(data: bytes, is_64: bool, sections: list[dict[str, int]], section_names: list[str]) -> bool:
    for index, section in enumerate(sections):
        if section_names[index] != ".dynamic":
            continue
        blob = _section_blob(data, section)
        entsize = section["entsize"] or (16 if is_64 else 8)
        for offset in range(0, len(blob), entsize):
            if offset + entsize > len(blob):
                break
            if is_64:
                d_tag, d_val = struct.unpack_from("<QQ", blob, offset)
            else:
                d_tag, d_val = struct.unpack_from("<II", blob, offset)
            if d_tag == 24:
                return True
            if d_tag == 30 and d_val & 0x8:
                return True
            if d_tag == 0x6FFFFFFB and d_val & 0x1:
                return True
    return False


def _section_blob(data: bytes, section: dict[str, int]) -> bytes:
    start = section["offset"]
    end = start + section["size"]
    return data[start:end]


def _scan_strings_and_sinks(report: Report, data: bytes, min_string_length: int) -> None:
    strings = sorted(set(_extract_ascii_strings(data, min_string_length)))
    token_hits = set()
    for item in strings:
        token_hits.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", item))
    suspicious = [
        s for s in strings if s in RISKY_SYMBOLS or "http://" in s or "https://" in s or "/bin/sh" in s
    ]
    suspicious.extend(sorted(token for token in token_hits if token in RISKY_SYMBOLS))
    suspicious = sorted(set(suspicious))
    report.suspicious_strings = suspicious[:100]
    _flag_risky_symbols(report, suspicious, "string")


def _extract_ascii_strings(data: bytes, min_length: int) -> list[str]:
    found: list[str] = []
    current = bytearray()
    for byte in data:
        if 32 <= byte <= 126:
            current.append(byte)
        else:
            if len(current) >= min_length:
                found.append(current.decode("ascii", errors="ignore"))
            current.clear()
    if len(current) >= min_length:
        found.append(current.decode("ascii", errors="ignore"))
    return found


def _flag_risky_symbols(report: Report, names: Iterable[str], origin: str) -> None:
    for name in names:
        if name in RISKY_SYMBOLS:
            severity, detail = RISKY_SYMBOLS[name]
            report.findings.append(
                Finding(severity, f"Risky {origin}: {name}", detail)
            )


def _dedupe_findings(report: Report) -> None:
    unique: dict[str, Finding] = {}
    for finding in report.findings:
        key = json.dumps(finding.to_dict(), sort_keys=True)
        unique[key] = finding
    report.findings = sorted(
        unique.values(),
        key=lambda item: ("high", "medium", "low").index(item.severity),
    )


def _read_c_string(data: bytes, offset: int) -> str:
    if offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("ascii", errors="ignore")
