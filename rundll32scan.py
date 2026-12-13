# Rundll32Scan Plugin for Volatility3
# Code checked by Claude Code


import atexit
import bisect
import concurrent.futures
import datetime
import hashlib
import logging
import ntpath
import os
import re
import sys
import textwrap
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.windows.extensions import network, pe
from volatility3.plugins import yarascan
from volatility3.cli import text_renderer
from volatility3.plugins.windows import netscan, poolscanner, vadinfo

vollog = logging.getLogger(__name__)


# Creates a variable of user writable folder that DLLs are uncommonly run from.
USER_WRITABLE_FOLDER_NAMES = (
    "AppData", r"APPDAT~\d", "Temp", "ProgramData", r"Users[\\/]Public",
    "Downloads", r"DOWNLO~\d", "Desktop", "Documents", r"DOCUME~\d",
)
USER_WRITABLE_FOLDERS = re.compile(
    r"[\\/](" + "|".join(USER_WRITABLE_FOLDER_NAMES) + r")[\\/]", re.IGNORECASE
)
# The same list for YARA, whose regular expressions need / written as \/
_YARA_USER_WRITABLE_FOLDERS = "(" + "|".join(
    name.replace("/", "\\/") for name in USER_WRITABLE_FOLDER_NAMES
) + ")"


# Embedded YARA rule set. Rules pulled from relevant pre-existing rules, online malware analyses, and open-source tests for known rundll32 exploits.

EMBEDDED_YARA_RULES = r"""
rule Reflective_Loader {
	meta:
		author = "Tort09"
		description = "Looking for Reflective DLL injection architecture"
	strings:
		$ref_loader_x86 = { 55 89 E5 53 83 EC ?? E8 00 00 00 00 5B 81 EB }
		$ref_loader_x64 = { 48 89 5C 24 ?? 48 89 74 24 ?? 57 48 83 EC ?? 4C 8B }
		$mz_header = { 4D 5A 90 00 }
	condition:
		$mz_header at 0 and ($ref_loader_x86 or $ref_loader_x64)
}


rule Self_Inject {
    meta:
        author = "Tort09"
        description = "Looking for a PE image that names the APIs for allocating memory, making it executable and starting a process, a combination used by packers and loaders that unpack code into memory"
    strings:
        $alloc = "VirtualAlloc"
        $protect = "VirtualProtect"
        $process = "CreateProcessInternal"
    condition:
        uint16(0) == 0x5a4d and all of them
}



rule Delete_ShimCache {
	meta:
		author = "ditekSHen"
		description = "Detects executables embedding anti-forensic artifcats of deletiing shim cache"
	strings:
		$s7 = "Rundll32.exe apphelp.dll,ShimFlushCache" ascii wide nocase
		$s8 = "Rundll32 apphelp.dll,ShimFlushCache" ascii wide nocase
		$m1 = ".dll,ShimFlushCache" ascii wide nocase
		$m2 = "rundll32" ascii wide nocase
	condition:
		uint16(0) == 0x5a4d and (1 of ($s*) or all of ($m*))
}


rule shellcode_get_eip {
	meta:
		author = "William Ballenthin"
		email = "william.ballenthin@fireeye.com"
		license = "Apache 2.0"
		copyright = "FireEye, Inc"
		description = "Match x86 that appears to fetch $PC."
	strings:
		$x86 = { e8 00 00 00 00 (58 | 5b | 59 | 5a | 5e | 5f) }

	condition:
		$x86
}


rule shellcode_peb_parsing {
	meta:
		author = "William Ballenthin"
		email = "william.ballenthin@fireeye.com"
		license = "Apache 2.0"
		copyright = "FireEye, Inc"
		description = "Match x86 that appears to manually traverse the TEB/PEB/LDR data."
	strings:
		$peb_parsing = { (64 a1 30 00 00 00 | 64 8b (1d | 0d | 15 | 35 | 3d) 30 00 00 00 | 31 (c0 | db | c9 | d2 | f6 | ff) [0-8] 64 8b ?? 30 ) [0-8] 8b ?? 0c [0-8] 8b ?? (0c | 14 | 1C) [0-8] 8b ?? (28 | 30) }
		$peb_parsing64 = { (48 65 A1 60 00 00 00 00 00 00 00 | 65 (48 | 4C) 8B ?? 60 00 00 00 | 65 A1 60 00 00 00 00 00 00 00 | 65 8b ?? ?? 00 FF FF | (48 31 (c0 | db | c9 | d2 | f6 | ff) | 4D 31 (c0 | c9)) [0-16] 65 (48 | 4d | 49 | 4c) 8b ?? 60) [0-16] (48 | 49 | 4C) 8B ?? 18 [0-16] (48 | 49 | 4C) 8B ?? (10 | 20 | 30) [0-16] (48 | 49 | 4C) 8B ?? (50 | 60) }
	condition:
		$peb_parsing or $peb_parsing64
}


rule shellcode_stack_strings {
	meta:
		author = "William Ballenthin"
		email = "william.ballenthin@fireeye.com"
		license = "Apache 2.0"
		copyright = "FireEye, Inc"
		description = "Match x86 that appears to be stack string creation."
	strings:
		$ss_small_bp = /(\xC6\x45.[a-zA-Z0-9 -~]){4,}\xC6\x45.\x00/
		$ss_small_bp_dword = /(\xC7\x45.[a-zA-Z0-9 -~]\x00[a-zA-Z0-9 -~]\x00){2,}\xC7\x45..\x00\x00\x00/
		$ss_big_bp = /(\xC6\x85.[\xF0-\xFF]\xFF\xFF[a-zA-Z0-9 -~]){4,}\xC6\x85.[\xF0-\xFF]\xFF\xFF\x00/
		$ss_small_sp = /(\xC6\x44\x24.[a-zA-Z0-9 -~]){4,}\xC6\x44\x24.\x00/
		$ss_big_sp = /(\xC6\x84\x24.[\x00-\x0F]\x00\x00[a-zA-Z0-9 -~]){4,}\xC6\x84\x24.[\x00-\x0F]\x00\x00\x00/
	condition:
		$ss_small_bp or $ss_small_bp_dword or $ss_big_bp or $ss_small_sp or $ss_big_sp
}


rule shellcode_shikataganai_encoding {
    meta:
        author = "Tort09"
        description = "Looking for the decoder stub of Metasploit's Shikata Ga Nai encoder as a way of testing for SGN encoding of malware"
    strings:
        $stub_start = {
            D9 74 24 F4
            [0-8] ( 58 | 5A | 5B | 5D | 5E | 5F )
            [0-8] ( 31 | 29 | 33 | 2B ) C9
            [0-8] ( B1 | B9 | 66 B9 )
        }
    condition:
        for any i in (1..#stub_start) : (
            for any fpu_at in (@stub_start[i] - 10 .. @stub_start[i] - 2) : (
                (uint8(fpu_at) & 0xF8) == 0xD8 and uint8(fpu_at + 1) >= 0xC0
            )
            and for any pop_at in (@stub_start[i] + 4 .. @stub_start[i] + 12) : (
                (uint8(pop_at) & 0xF8) == 0x58 and uint8(pop_at) != 0x59 and uint8(pop_at) != 0x5C
                and for any xor_at in (@stub_start[i] + 9 .. @stub_start[i] + 60) : (
                    uint8(xor_at) == 0x31
                    and (uint8(xor_at + 1) & 0xC0) == 0x40
                    and (uint8(xor_at + 1) & 0x07) == (uint8(pop_at) & 0x07)
                    and ((uint8(xor_at + 1) >> 3) & 0x07) != (uint8(pop_at) & 0x07)
                    and ((uint8(xor_at + 1) >> 3) & 0x07) != 1
                    and ((uint8(xor_at + 1) >> 3) & 0x07) != 4
                    and for any key_at in (@stub_start[i] - 16 .. xor_at - 5) : (
                        uint8(key_at) == 0xB8 + ((uint8(xor_at + 1) >> 3) & 0x07)
                        or (uint8(key_at) == 0xA1 and (uint8(xor_at + 1) & 0x38) == 0)
                    )
                )
            )
        )
}


rule MSHTML_JavaScript {
    meta:
        author = "Tort09"
        description = "Looking for rundll32 running JavaScript through mshtml"
    strings:
        // javascript:"\..\mshtml,RunHTMLApplication ";... and the same with the parts in the other order,
        // by export name or ordinal 135, with extra quotes, spaces or commas around the comma
        $proto_first  = /javascript:[^\r\n\x00]{0,260}mshtml(\.dll)?["' \t]{0,10}(,[ \t]{0,10}){1,5}(RunHTMLApplication|#\+?0*135)\b/ nocase ascii wide
        $mshtml_first = /mshtml(\.dll)?["' \t]{0,10}(,[ \t]{0,10}){1,5}(RunHTMLApplication|#\+?0*135)\b[^\r\n\x00]{0,260}javascript:/ nocase ascii wide
    condition:
        any of them
}

rule MSHTML_VBScript {
    meta:
        author = "Tort09"
        description = "Looking for rundll32 running VBScript through mshtml"
    strings:
        $proto_first  = /vbscript:[^\r\n\x00]{0,260}mshtml(\.dll)?["' \t]{0,10}(,[ \t]{0,10}){1,5}(RunHTMLApplication|#\+?0*135)\b/ nocase ascii wide
        $mshtml_first = /mshtml(\.dll)?["' \t]{0,10}(,[ \t]{0,10}){1,5}(RunHTMLApplication|#\+?0*135)\b[^\r\n\x00]{0,260}vbscript:/ nocase ascii wide
    condition:
        any of them
}


rule ComSvcs_MiniDump {
    meta:
        author = "Tort09"
        description = "Looking rundll32 using comsvcs.dll MiniDump to dump process memory. Typically a sign of dumping LSASS"
    strings:
        $dump = /\bcomsvcs(\.dll)?["' ]{0,3},\s{0,5}(MiniDumpW?|#\s{0,3}\+?0*24)\b/ nocase ascii wide
    condition:
        $dump
}

rule Suspicious_DLL_Load {
    meta:
        author = "Tort09"
        description = "Looking for rundll32 loading a file from a user-writable folder, a file whose extension is not a DLL, an export by ordinal from outside System32/SysWOW64, or a cpl file from a user-writable folder"
    strings:
        $user_writable_folder = /[\\\/]{USER_WRITABLE_FOLDERS}[\\\/][^,\r\n\x00]{1,260}["' ]{0,3},\s{0,5}[#A-Za-z_]/ nocase ascii wide
        $non_dll_extension = /\.(png|jpe?g|gif|bmp|ico|txt|log|dat|tmp|temp|bin|db|ini|init|pdf|docx?|xlsx?|zip)["']?,[#A-Za-z_]/ nocase ascii wide
        $cpl_user_writable_folder = /\bshell32(\.dll)?["' ]{0,3},\s{0,5}Control_RunDLL(AsUser)?\s{1,5}["']?[^"\r\n\x00]{0,260}[\\\/]{USER_WRITABLE_FOLDERS}[\\\/][^"\r\n\x00]{1,260}/ nocase ascii wide
        $ordinal_export = /\.[A-Za-z0-9]{1,5}["' ]{0,3},\s{0,5}#[+-]?\d{1,10}\b/ nocase ascii wide
        $system_ordinal_export = /[\\\/](System32|SysWOW64)[\\\/][^,\r\n\x00\\\/]{1,64}["' ]{0,3},\s{0,5}#[+-]?\d{1,10}\b/ nocase ascii wide private
    condition:
        $user_writable_folder or $non_dll_extension or $cpl_user_writable_folder
        or #ordinal_export > #system_ordinal_export
}

""".replace("{USER_WRITABLE_FOLDERS}", _YARA_USER_WRITABLE_FOLDERS)

# MZHeader and MZWiped are kept out of the main YARA rule set because page protection is not visible to YARA, so they are only run on PAGE_EXECUTE_READWRITE regions, or PAGE_EXECUTE_WRITECOPY regions without a backing file.
PE_HEADER_YARA_RULES = r"""
rule MZHeader {
    meta:
        description = "Looking for an MZ header at the start of a page in rundll32's executable, writable memory"
    strings:
        $mz = "MZ"
    condition:
        for any i in (1..#mz) : (@mz[i] % 0x1000 == 0)
}

rule MZWiped {
    meta:
        description = "Flagging if a valid PE header is missing the MZ header at the start of a page"
    strings:
        $pe = { 50 45 00 00 }
    condition:
        for any i in (1..#pe) : (
            @pe[i] % 0x1000 < 0x400 and
            (uint16(@pe[i] + 4) == 0x014C or uint16(@pe[i] + 4) == 0x8664) and
            (uint16(@pe[i] + 0x18) == 0x010B or uint16(@pe[i] + 0x18) == 0x020B) and
            uint16(@pe[i] - (@pe[i] % 0x1000)) != 0x5A4D
        )
}
"""





# Naming subsequent checks so that they can be included in the same output section as the YARA rule checks. 
MZHEADER_RULE_NAME = "MZHeader"
MZWIPED_RULE_NAME = "MZWiped"
PE_HEADER_RULE_NAMES = (MZHEADER_RULE_NAME, MZWIPED_RULE_NAME)

EMPTY_CMDLINE_RULE_NAME = "EmptyCommandLine"
CMDLINE_ERASED_RULE_NAME = "CommandLineErased"
CMDLINE_TRICKS_RULE_NAME = "CmdLineSpellingTricks"

WRONG_LOCATION_RULE_NAME = "Rundll32_Wrong_Location"
SIDELOAD_RULE_NAME = "Sideloaded_Module"
RENAMED_RULE_NAME = "Renamed_Rundll32"



# Setting up checks that will be run in places like _EPROCESS. Because of this, they cannot be traditional YARA rules. But the plugin scans those objects with the checks and reports aberations similarly to YARA rules. 

# Where the real rundll32.exe is
EXPECTED_RUNDLL32_PATH = re.compile(
    r"[\\/]Windows[\\/](System32|SysWOW64)[\\/]rundll32\.exe$", re.IGNORECASE
)
# The same folders, for a renamed copy whose file name is not rundll32.exe
EXPECTED_RUNDLL32_FOLDER = re.compile(
    r"[\\/]Windows[\\/](System32|SysWOW64)[\\/][^\\/]+$", re.IGNORECASE
)
# Looking for intentionally misspelled versions of rundll32 and comparing them against the real name in a later check
LOOKALIKE_CHARACTERS = str.maketrans({"1": "l", "i": "l", "|": "l", "0": "o", "r": "n"})
FOLDED_RUNDLL32 = "rundll32.exe".translate(LOOKALIKE_CHARACTERS)

# Microsoft Defender runs from ProgramData and puts its DLLs into every process. This will ensure it is not constantly flagged as a false positive.
TRUSTED_MODULE_FOLDERS = re.compile(
    r"[\\/]ProgramData[\\/]Microsoft[\\/]Windows Defender[\\/]", re.IGNORECASE
)
# Where Windows' own DLLs are loaded from
SYSTEM_DLL_FOLDERS = re.compile(
    r"^(?:[A-Za-z]:)?[\\/]Windows[\\/](System32|SysWOW64|WinSxS)[\\/]", re.IGNORECASE
)


# Earlier versions of the plugin test were flagging Windows .mui files because they start with MZ and are not put in the loader lists. This code was added to skip them and reduce the number of false positives.
SYSTEM_MUI_FILES = re.compile(
    r"^(?:[A-Za-z]:)?[\\/]Windows[\\/]"
    r"(?:(?:System32|SysWOW64)[\\/][a-z]{2,3}(?:-[a-z0-9]{2,8}){1,3}"  # System32\en-US
    r"|[a-z]{2,3}(?:-[a-z0-9]{2,8}){1,3}"  # \Windows\en-US
    r"|WinSxS[\\/][^\\/]+)"  # \Windows\WinSxS\<component>
    r"[\\/][^\\/]+\.mui$",
    re.IGNORECASE,
)







# Grouping rules and their outputs by incorrect load path or by potential code injection. This should make it easier to analyze all of the outputs in Volatility
PATH_FLAG_RULES = frozenset(
    {
        "Suspicious_DLL_Load",
        "ComSvcs_MiniDump",
        EMPTY_CMDLINE_RULE_NAME,
        CMDLINE_ERASED_RULE_NAME,
        CMDLINE_TRICKS_RULE_NAME,
        WRONG_LOCATION_RULE_NAME,
        SIDELOAD_RULE_NAME,
        RENAMED_RULE_NAME,
    }
)

INJECT_FLAG_RULES = frozenset(
    {
        MZHEADER_RULE_NAME,
        MZWIPED_RULE_NAME,
        "MSHTML_VBScript",
        "MSHTML_JavaScript",
        "shellcode_shikataganai_encoding",
        "shellcode_stack_strings",
        "shellcode_peb_parsing",
        "shellcode_get_eip",
        "Delete_ShimCache",
        "Self_Inject",
        "Reflective_Loader",
    }
)

# The Reflective_Loader rule was catching too many legitimate DLLs in tests. To prevent alert fatigue, the rule is now only flags locations not backed by a file. This may skip very specific malware activity, but the tests for this plugin did not find any instances where this change missed legitimate malware activity.
UNBACKED_ONLY_RULES = frozenset({"Reflective_Loader"})




# Basic info gathering (PID, name, etc) starts here

# Necessary in case the plugin can't find the times for a process. The plugin crashes if it tries to compare None to a real time and this solves that issue.
EARLIEST = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


# Pulls the information that the plugin needs from _EPROCESS so that it can be used for later checks
class ProcessInfo(NamedTuple):

    proc: Any  # _EPROCESS
    pid: int
    ppid: int
    name: str
    time_created: Any  
    time_closed: Any
    created: Optional[datetime.datetime]  # for comparisons: None if unreadable or not set
    closed: Optional[datetime.datetime]


# One network connection or listener, as windows.netscan lists it
class Connection(NamedTuple):
    proto: str
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    state: str
    owner: Optional[str]  # name of the owning process, None if unreadable
    created: Optional[datetime.datetime]  # None if unreadable


# Running a pool scan so that any identified rundll32 processes can be checked with NetScan, YaraScan, and the malware rules.
class Rundll32Scan(interfaces.plugins.PluginInterface):
    """Finds rundll32.exe processes and checks them for signs of abuse."""

    _required_framework_version = (2, 26, 0)
    _version = (2, 13, 0)

    # In order to make the scan faster and smoother, Claude Code suggested the following updates to the search
    # Upper limit on memory regions read but not yet scanned by YARA
    _MAX_PENDING_BYTES = 512 * 1024 * 1024
    
    # Longest stretch searched on each side of a match to find the string it sits in
    _MAX_STRING_BYTES = 0x10000

    # Some tests may flag a lot of issues, particularly if the tests are not properly tuned to unanticipated outputs. This caps the number of matches to 10 to prevent the analyst from being overwhelmed by the output
    _MAX_SHOWN_MATCHES = 10
    # ^^^^^^ same issue for the number of addresses and characters listed in the output
    _MAX_LISTED_ADDRESSES = 20
    _MAX_CONTEXT_CHARS = 200

    # Lists the process pool tag for newer Windows versions
    _PROCESS_POOL_TAGS = [b"Proc"]

    # Bytes shown in each MZHeader hexdump, the same amount that the malfind plugin shows when run on its own
    _HEXDUMP_LENGTH = 64
    _PAGE_SIZE = 0x1000
    # The internet suggests that a PE header is normally within this distance of the start of its image. This may miss some things but it is better than scanning every byte for PE headers.
    _MAX_PE_HEADER_OFFSET = 0x400
    # Memory protections whose regions are checked by MZHeader and MZWiped
    _PE_CHECK_PROTECTIONS = ("PAGE_EXECUTE_READWRITE", "PAGE_EXECUTE_WRITECOPY")




    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="yarascan", component=yarascan.YaraScan, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="netscan", component=netscan.NetScan, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="poolscanner", component=poolscanner.PoolScanner, version=(3, 0, 0)
            ),
        ]

    @staticmethod
    def _as_datetime(value: Any) -> Optional[datetime.datetime]:
        return value if isinstance(value, datetime.datetime) else None


# Reads a process record's PID, PPID, name and times. Raises InvalidAddressException if the PID, PPID or name is unreadable
    def _info(self, proc: interfaces.objects.ObjectInterface) -> ProcessInfo:
        cache = self.__dict__.setdefault("_info_cache", {})
        key = (proc.vol.layer_name, proc.vol.offset)
        info = cache.get(key)
        if info is None:
            pid = int(proc.UniqueProcessId)
            ppid = int(proc.InheritedFromUniqueProcessId)
            name = proc.ImageFileName.cast(
                "string", max_length=proc.ImageFileName.vol.count, errors="replace"
            )
            times = []
            for get_time in (proc.get_create_time, proc.get_exit_time):
                try:
                    times.append(get_time())
                except exceptions.InvalidAddressException:
                    times.append(renderers.UnreadableValue())
            info = cache[key] = ProcessInfo(
                proc, pid, ppid, name, times[0], times[1],
                self._as_datetime(times[0]), self._as_datetime(times[1]),
            )
        return info

# Confirms each process is unique and the output isn't duplicated
    def _unique_processes(
        self, processes: List[interfaces.objects.ObjectInterface]
    ) -> List[ProcessInfo]:
        unique = {}
        for proc in processes:
            try:
                info = self._info(proc)
            except exceptions.InvalidAddressException:
                continue
            unique.setdefault((info.pid, info.created), info)
        return list(unique.values())


# True if a parent has the correct PID for a child PPID and both processes were alive at the same time. 
    @staticmethod
    def _started(parent: ProcessInfo, child: ProcessInfo) -> bool:
        if child is parent or child.ppid != parent.pid:
            return False
        if child.created is None:
            return True
        if parent.created is not None and child.created < parent.created:
            return False
        return not (parent.closed is not None and child.created > parent.closed)

# If PIDs are reused, this sets the last process with the PID as the parent for child/parent checks
    @classmethod
    def _find_parent(cls, child: ProcessInfo, infos: List[ProcessInfo]) -> Optional[ProcessInfo]:
        return max(
            (info for info in infos if cls._started(info, child)),
            key=lambda info: info.created or EARLIEST,
            default=None,
        )

    @staticmethod
    def _compile_rules(source: str = EMBEDDED_YARA_RULES):
        if yarascan.USE_YARA_X:
            return yarascan.yara_x.compile(source)
        return yarascan.yara.compile(source=source)


# Claude Code suggested combining the pool scans for PsScan and NetScan into a single check to speed up the checks and reduce duplicated effort
    def _pool_scan(
        self,
    ) -> Tuple[List[interfaces.objects.ObjectInterface], Dict[int, List[Connection]]]:
        kernel = self.context.modules[self.config["kernel"]]
        process_constraints = poolscanner.PoolScanner.builtin_constraints(
            kernel.symbol_table_name, self._PROCESS_POOL_TAGS
        )
        process_tags = {constraint.tag for constraint in process_constraints}
        network_constraints = []
        try:
            netscan_table = netscan.NetScan.create_netscan_symbol_table(
                self.context, self.config["kernel"], self.config_path
            )
            network_constraints = netscan.NetScan.create_netscan_constraints(
                self.context, netscan_table
            )
        except Exception as excp:
            vollog.warning(f"Network connections could not be scanned and are not shown: {excp}")

        processes = []
        by_pid: Dict[int, List[Connection]] = {}
        for constraint, mem_object, _header in poolscanner.PoolScanner.generate_pool_scan(
            self.context, self.config["kernel"], process_constraints + network_constraints
        ):
            if constraint.tag in process_tags:
                processes.append(mem_object)
                continue
            # Damaged network objects are skipped so they can't break the scan
            try:
                if not mem_object.is_valid():
                    continue
                for pid, connection in self._network_rows(mem_object):
                    by_pid.setdefault(pid, []).append(connection)
            except Exception:
                continue
        return processes, by_pid

# Checks the kernel virtual layer. May not find results for machines older than Windows 10, but the internet seems to believe those are <1% of all Windows machines running
    def _virtual_process(
        self, proc: interfaces.objects.ObjectInterface
    ) -> Optional[interfaces.objects.ObjectInterface]:
        kernel = self.context.modules[self.config["kernel"]]
        return proc if proc.vol.layer_name == kernel.layer_name else None

    def _get_peb(self, proc: interfaces.objects.ObjectInterface, proc_layer_name: str):
        return self.context.object(
            proc.get_symbol_table_name() + constants.BANG + "_PEB",
            layer_name=proc_layer_name,
            offset=proc.Peb,
        )



# LdrModule checks start here
# Runs the LdrModules check on the memory similarly to that plugin. Returns "none" if the process information is unavailable, like a closed process
    def _ldrmodules_check(
        self, proc: interfaces.objects.ObjectInterface, proc_layer_name: str, pe_table_name: str
    ) -> Optional[List[Tuple[int, bool, bool, bool, str, bool]]]:

        try:
            image_base = int(self._get_peb(proc, proc_layer_name).ImageBaseAddress)

            load_order = {int(mod.DllBase) for mod in proc.load_order_modules()}
            init_order = {int(mod.DllBase) for mod in proc.init_order_modules()}
            mem_order = {int(mod.DllBase) for mod in proc.mem_order_modules()}

            mapped_files = []
            for vad in vadinfo.VadInfo.list_vads(proc):
                dos_header = self.context.object(
                    pe_table_name + constants.BANG + "_IMAGE_DOS_HEADER",
                    offset=vad.get_start(),
                    layer_name=proc_layer_name,
                )
                try:
                    if dos_header.e_magic != 0x5A4D:
                        continue
                except exceptions.InvalidAddressException:
                    continue
                mapped_path = vad.get_file_name()
                mapped_path = mapped_path if isinstance(mapped_path, str) else "N/A"
                if SYSTEM_MUI_FILES.search(mapped_path):
                    continue
                mapped_files.append((vad.get_start(), mapped_path))
        except exceptions.InvalidAddressException:
            return None

        if not mapped_files:
            return None

        return [
            (
                base,
                base in load_order,
                base in init_order,
                base in mem_order,
                mapped_path,
                base == image_base,
            )
            for base, mapped_path in sorted(mapped_files)
        ]

# Adds a check for whether rundll32 is missing loader info or has incorrect LdrModules output
    @staticmethod
    def _ldr_anomalies(modules: Optional[List[Tuple]]) -> List[Tuple]:
        
        if modules is None:
            return []
        return [
            module
            for module in modules
            if not (module[1] and (module[2] or module[5]) and module[3])
        ]




# YARA checks start here
# Checks if information is printable text
    @staticmethod
    def _printable(byte: int) -> bool:
        return 0x20 <= byte <= 0x7E or byte == 0x09

# Classifies info as either UTF, ASCII, or binary 
    @classmethod
    def _match_kind(cls, matched: bytes) -> str:

        printable = cls._printable
        if (
            len(matched) >= 2
            and len(matched) % 2 == 0
            and all(printable(b) for b in matched[0::2])
            and not any(matched[1::2])
        ):
            return "UTF-16"
        if matched and all(printable(b) for b in matched):
            return "ASCII"
        return "hex"

# Grabs full string for UTF or ASCII encoded YARA hits to give analyst full context
    @classmethod
    def _string_span(cls, data: bytes, offset: int, length: int, kind: str) -> Tuple[int, int]:
        if kind == "hex":
            return offset, offset + length
        printable, limit = cls._printable, cls._MAX_STRING_BYTES
        step = 2 if kind == "UTF-16" else 1
        begin = offset
        while (
            begin >= step
            and offset - begin < limit
            and printable(data[begin - step])
            and (step == 1 or data[begin - 1] == 0)
        ):
            begin -= step
        end = offset + length
        while (
            end + step - 1 < len(data)
            and end - offset < limit
            and printable(data[end])
            and (step == 1 or data[end + 1] == 0)
        ):
            end += step
        return begin, end

    @staticmethod
    def _decode(kind: str, raw: bytes) -> str:
        if kind == "UTF-16":
            return raw.decode("utf-16-le", errors="replace")
        if kind == "ASCII":
            return raw.decode("ascii", errors="replace")
        return raw[:32].hex(" ") + (" ..." if len(raw) > 32 else "")

# Sets max number of characters to grab around a YARA hit so that the plugin doesn't print out a full paragraph
    @classmethod
    def _context(cls, data: bytes, kind: str, span: Tuple[int, int], hit: Tuple[int, int]) -> str:
        if kind == "hex":
            return cls._decode(kind, data[hit[0] : hit[1]])
        width = cls._MAX_CONTEXT_CHARS * (2 if kind == "UTF-16" else 1)
        begin = max(span[0], hit[0] - width)
        end = min(span[1], hit[1] + width)
        text = cls._decode(kind, data[begin:end])
        return ("..." if begin > span[0] else "") + text + ("..." if end < span[1] else "")

#Finds any YARA matches in a memory region
    @staticmethod
    def _match_details(rules, data: bytes, start: int) -> Dict[str, Tuple[int, List[Tuple]]]:

        try:
            matching_rules = Rundll32Scan._matching_rules(rules, data)
        except Exception as excp:
            vollog.warning(f"YARA failed to scan the region at 0x{start:x}: {excp}")
            return {}

        results = {}
        for rule_name, rule_match in matching_rules:
            # Combines matches that fall in the same string into one location to keep the output simple to read
            spans: Dict[str, List[Tuple[int, int]]] = {"UTF-16": [], "ASCII": [], "hex": []}
            locations: Dict[Tuple[str, Tuple[int, int]], List] = {}
            for identifier, offset, length in Rundll32Scan._string_matches(rule_match):
                kind = Rundll32Scan._match_kind(data[offset : offset + length])
                known = spans[kind]
                index = bisect.bisect_right(known, (offset, len(data) + 1)) - 1
                if kind != "hex" and index >= 0 and known[index][0] <= offset < known[index][1]:
                    span = known[index]
                else:
                    span = Rundll32Scan._string_span(data, offset, length, kind)
                    bisect.insort(known, span)
                location = locations.setdefault((kind, span), [offset, offset + length, set()])
                location[0] = min(location[0], offset)
                location[1] = max(location[1], offset + length)
                location[2].add(identifier)

            # Group matches by the exact bytes the rule matched
            groups: Dict[Tuple[str, bytes], List] = {}
            for (kind, span), (hit_start, hit_end, identifiers) in sorted(
                locations.items(), key=lambda item: item[1][0]
            ):
                key = (kind, data[hit_start:hit_end])
                group = groups.get(key)
                if group is None:
                    if len(groups) >= Rundll32Scan._MAX_SHOWN_MATCHES:
                        continue
                    group = groups[key] = [
                        set(),
                        kind,
                        Rundll32Scan._context(data, kind, span, (hit_start, hit_end)),
                        Rundll32Scan._decode(kind, key[1]),
                        [],
                        0,
                    ]
                group[0] |= identifiers
                if len(group[4]) < Rundll32Scan._MAX_LISTED_ADDRESSES:
                    group[4].append(hit_start)
                group[5] += 1

            results[rule_name] = (
                len(locations),
                [
                    (key, frozenset(ids), kind, context, hit_text, tuple(offsets), count)
                    for key, (ids, kind, context, hit_text, offsets, count) in groups.items()
                ],
            )
        return results

# YARA checks are run one region at a time so this merges all of those individual checks into a single output
    @staticmethod
    def _merge_yara_results(scans: List[Tuple[int, concurrent.futures.Future, bool]]) -> Dict:
        merged: Dict[str, List] = {}
        for region_start, future, file_backed in scans:
            # Results can be shared between processes so they are copied here instead of being changed
            for rule_name, (total, groups) in future.result().items():
                if file_backed and rule_name in UNBACKED_ONLY_RULES:
                    continue
                rule = merged.setdefault(rule_name, [0, {}])
                rule[0] += total
                for key, ids, kind, context, hit_text, offsets, count in groups:
                    addresses = [region_start + offset for offset in offsets]
                    group = rule[1].get(key)
                    if group is None:
                        rule[1][key] = [set(ids), kind, context, hit_text, addresses, count]
                        continue
                    group[0] |= ids
                    if min(addresses) < min(group[4]):
                        group[2] = context
                    group[4] += addresses
                    group[5] += count

        results = {}
        for rule_name, (total, groups) in merged.items():
            ordered = sorted(groups.values(), key=lambda group: min(group[4]))
            results[rule_name] = (
                total,
                [
                    (
                        sorted(ids),
                        kind,
                        context,
                        hit_text,
                        sorted(addresses)[: Rundll32Scan._MAX_LISTED_ADDRESSES],
                        count,
                    )
                    for ids, kind, context, hit_text, addresses, count in ordered[
                        : Rundll32Scan._MAX_SHOWN_MATCHES
                    ]
                ],
            )
        return results

# Pulls out string id, offset, and length for each string matching a YARA rule
    @staticmethod
    def _string_matches(rule_match) -> Iterable[Tuple[str, int, int]]:

        if yarascan.USE_YARA_X:
            for pattern in rule_match.patterns:
                for match in pattern.matches:
                    yield pattern.identifier, match.offset, match.length
        elif yarascan.YaraScan.yara_returns_instances():
            for string_match in rule_match.strings:
                for instance in string_match.instances:
                    yield string_match.identifier, instance.offset, instance.matched_length
        else:
            for offset, identifier, value in rule_match.strings:
                yield identifier, offset, len(value)

# Returns the name and data for the YARA rule that matched
    @staticmethod
    def _matching_rules(rules, data: bytes) -> List[Tuple[str, Any]]:
        if yarascan.USE_YARA_X:
            return [(rule.identifier, rule) for rule in rules.scan(data).matching_rules]
        return [(match.rule, match) for match in rules.match(data=data)]

#Runs the MZWiped test on each reported offset
    @classmethod
    def _is_wiped_pe_header(cls, data: bytes, offset: int) -> bool:
        page_start = offset - offset % cls._PAGE_SIZE
        if offset - page_start >= cls._MAX_PE_HEADER_OFFSET or offset + 0x1A > len(data):
            return False
        machine = int.from_bytes(data[offset + 4 : offset + 6], "little")
        magic = int.from_bytes(data[offset + 0x18 : offset + 0x1A], "little")
        return (
            machine in (0x014C, 0x8664)
            and magic in (0x010B, 0x020B)
            and data[page_start : page_start + 2] != b"MZ"
        )

# Returns the output information (Start VPN, End VPN, Protection, Address) for each MZHeader and MZWiped match
    def _pe_header_check(self, pe_rules, data: bytes, vad, protection: str) -> List[Tuple]:
        hits = []
        start = vad.get_start()
        try:
            matching_rules = self._matching_rules(pe_rules, data)
        except Exception as excp:
            vollog.warning(f"YARA failed to scan the region at 0x{start:x}: {excp}")
            return []
        for rule_name, rule_match in matching_rules:
            offsets = sorted({offset for _, offset, _ in self._string_matches(rule_match)})
            for offset in offsets:
                if rule_name == MZHEADER_RULE_NAME and offset % self._PAGE_SIZE == 0:
                    dumps = [("Hexdump", data[offset : offset + self._HEXDUMP_LENGTH])]
                elif rule_name == MZWIPED_RULE_NAME and self._is_wiped_pe_header(data, offset):
                    page_start = offset - offset % self._PAGE_SIZE
                    dumps = [
                        (
                            f"Hexdump (page start 0x{start + page_start:x})",
                            data[page_start : page_start + self._HEXDUMP_LENGTH],
                        ),
                        (
                            "Hexdump (PE header)",
                            data[offset : offset + self._HEXDUMP_LENGTH],
                        ),
                    ]
                else:
                    continue
                hits.append(
                    (rule_name, start, vad.get_end(), protection, start + offset, dumps)
                )
        return hits




# Command line checks start here
# Checks the state of the command line and assigns it a status of either ok, erased, or unavailable based on whether the command line still exists in memory and has any data in it 
    def _read_cmdline_state(
        self, proc: interfaces.objects.ObjectInterface, proc_layer_name: str
    ) -> Dict[str, Any]:
        state = {"status": "unavailable", "text": None, "buffer": None, "length": None, "max_length": None}
        try:
            command_line = self._get_peb(proc, proc_layer_name).ProcessParameters.CommandLine
            length = int(command_line.Length)
            max_length = int(command_line.MaximumLength)
            buffer = int(command_line.Buffer)
        except exceptions.InvalidAddressException:
            return state
        state.update(buffer=buffer, length=length, max_length=max_length)

        if length == 0:
            state["status"] = "erased"
            return state
        try:
            raw = self.context.layers[proc_layer_name].read(buffer, length)
        except exceptions.InvalidAddressException:
            return state
        if not any(raw):
            state["status"] = "erased"
            return state

        # Decoded as windows.cmdline's CommandLine.get_string() does it
        decoded = raw.decode("utf-16-le", errors="replace")
        state.update(status="ok", text=decoded.split("\x00", 1)[0] or decoded)
        return state


# Grabs the command line string for parent processes that start up rundll32 so that it can be compared against checks
    def _parent_cmdline(self, parent: ProcessInfo) -> Optional[str]:
        """The parent's command line if it mentions rundll32, otherwise None. Two rundll32
        processes often share a parent, so each parent is read only once and the result kept."""
        cache = self.__dict__.setdefault("_parent_cmdline_cache", {})
        key = (parent.pid, parent.created)
        if key not in cache:
            cache[key] = None
            vparent = self._virtual_process(parent.proc)
            if vparent is not None:
                try:
                    proc_layer_name = vparent.add_process_layer()
                except exceptions.InvalidAddressException:
                    return None
                text = self._read_cmdline_state(vparent, proc_layer_name)["text"]
                if text and "rundll32" in text.lower():
                    cache[key] = text
        return cache[key]

# Splits command line text into program name and arguments so that specific checks can be applied to each
    @staticmethod
    def _split_program(command_line: str) -> Tuple[str, str]:
        text = command_line.strip()
        if text.startswith('"'):
            closing_quote = text.find('"', 1)
            if closing_quote == -1:
                return text, ""
            return text[: closing_quote + 1], text[closing_quote + 1 :]
        space = re.search(r"\s", text)
        if space is None:
            return text, ""
        return text[: space.start()], text[space.start() :]

# Splits command line text at the comma so specific checks can be applied to it
    @classmethod
    def _cmdline_parts(cls, command_line: str) -> Tuple[str, str, str, str]:
        program, arguments = cls._split_program(command_line)
        comma = arguments.find(",")
        if comma == -1:
            return program, arguments, "", ""
        dll_part = arguments[:comma].rstrip()
        separator = arguments[len(dll_part) : comma] + re.match(r"[\s,]*", arguments[comma:]).group()
        return program, dll_part, separator, arguments[len(dll_part) + len(separator) :]

# Checks for empty command lines for rundll32 processes. Some malware are known to leave this evidence
    @classmethod
    def _has_no_arguments(cls, command_line: str) -> bool:
        
        if not command_line.strip():
            return False
        return not cls._split_program(command_line)[1].strip()



# Claude Code suggested adding this check for abnormally written command line paths like forward slashes or additional commas
    @classmethod
    def _spelling_tricks(cls, command_line: str) -> List[str]:
        _, dll_part, separator, _ = cls._cmdline_parts(command_line)
        tricks = []
        if "/" in dll_part:
            tricks.append("forward slashes in the DLL path")
        if re.search(r"~\d", dll_part):
            tricks.append("8.3 short name in the DLL path")
        if separator.count(",") > 1:
            tricks.append("repeated commas between the DLL and the export")
        if separator.strip(","):
            tricks.append("spaces around the comma between the DLL and the export")
        if re.search(r"[ \t]{2,}", dll_part):
            tricks.append("extra spaces before or inside the DLL path")
        return tricks

# Normalizes the command line so that it can be run against the YARA rules even if it was written with spelling tricks
    @classmethod
    def _normalize_cmdline(cls, command_line: str) -> str:
        program, dll_part, separator, rest = cls._cmdline_parts(command_line)
        dll = re.sub(r"[ \t]{2,}", " ", dll_part.strip()).replace("/", "\\")
        return f"{program} {dll}" + ("," + rest if separator else "")



# Grabs name of the dll from the command line for checks
    @classmethod
    def _cmdline_dll_name(cls, command_line: Optional[str]) -> Optional[str]:

        if not command_line:
            return None
        dll = cls._cmdline_parts(command_line)[1].strip().strip("\"' ").replace("/", "\\")
        name = ntpath.basename(dll).lower()
        if not name:
            return None
        return name if "." in name else name + ".dll"

# Runs the YARA rules on the command line in UTF-16 format. Returns each matching rule with the names of its strings that matched (such as $user_writable_folder)
    @staticmethod
    def _scan_cmdline(rules, command_line: str) -> Dict[str, List[str]]:
        try:
            return {
                rule_name: sorted({ident for ident, _, _ in Rundll32Scan._string_matches(match)})
                for rule_name, match in Rundll32Scan._matching_rules(
                    rules, command_line.encode("utf-16-le")
                )
            }
        except Exception as excp:
            vollog.warning(f"YARA failed to scan a command line: {excp}")
            return {}





# Load path checks start here
# Checks whether rundll32 is run from System32/SysWOW64. Returns True if it is run from any other folder path
    @staticmethod
    def _wrong_location(image_path: Optional[str], folder_only: bool = False) -> bool:
        expected = EXPECTED_RUNDLL32_FOLDER if folder_only else EXPECTED_RUNDLL32_PATH
        return bool(
            image_path
            and re.search(r"[\\/]", image_path)
            and not expected.search(image_path)
        )

# Makes file path name uniform no matter where its read in memory. PEB and VAD tend to have different formats for file paths
    @staticmethod
    def _strip_drive(path: str) -> str:
        return re.sub(r"^(\\\?\?\\)?[A-Za-z]:", "", path)

# Checks the file the process was started from using the information already pulled from the Ldr_modules check
    def _image_path(
        self,
        proc: interfaces.objects.ObjectInterface,
        proc_layer_name: str,
        ldr_modules: Optional[List[Tuple]],
    ) -> Tuple[Optional[str], str]:
        for _base, _in_load, _in_init, _in_mem, mapped_path, is_image in ldr_modules or []:
            if is_image and mapped_path != "N/A":
                return mapped_path, "file mapped at the image base"
        try:
            path = self._get_peb(proc, proc_layer_name).ProcessParameters.ImagePathName.get_string()
        except exceptions.InvalidAddressException:
            return None, ""
        return (path, "PEB ImagePathName") if path else (None, "")

# Checks for DLLs not in the command line that were loaded from a user writeable folder or the same folder as rundll32
    @classmethod
    def _sideloaded_modules(
        cls,
        ldr_modules: Optional[List[Tuple]],
        command_line: Optional[str],
        image_path: Optional[str],
        renamed: bool = False,
    ) -> List[Tuple[int, str, str]]:
        if not ldr_modules:
            return []
        cmdline_dll = cls._cmdline_dll_name(command_line)
        image_dir = None
        if cls._wrong_location(image_path, folder_only=renamed):
            image_dir = ntpath.dirname(cls._strip_drive(image_path)).lower()
        hits = []
        for base, _in_load, _in_init, _in_mem, mapped_path, is_image in ldr_modules:
            if is_image or mapped_path == "N/A" or TRUSTED_MODULE_FOLDERS.search(mapped_path):
                continue
            if cmdline_dll and ntpath.basename(mapped_path).lower() == cmdline_dll:
                continue
            if image_dir and ntpath.dirname(cls._strip_drive(mapped_path)).lower() == image_dir:
                hits.append((base, mapped_path, "same folder as rundll32.exe"))
            elif USER_WRITABLE_FOLDERS.search(mapped_path):
                hits.append((base, mapped_path, "user-writable folder"))
        return hits






# Renaming Checks Start here
# Counts the number of edits to a string to determine how many characters changed from the original "rundll32" name. Used to catch things like rundll33 or rundl32 changes to hide the process
    @staticmethod
    def _edit_distance(first: str, second: str) -> int:
        previous = list(range(len(second) + 1))
        for i, char in enumerate(first, 1):
            current = [i]
            for j, other in enumerate(second, 1):
                current.append(
                    min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char != other))
                )
            previous = current
        return previous[-1]

# Produces the output for how a process that failed the name spelling check is trying to imitate rundll32
    @classmethod
    def _lookalike_reason(cls, name: str) -> Optional[str]:
        lowered = name.lower()
        if lowered == "rundll32.exe":
            return None
        folded = lowered.translate(LOOKALIKE_CHARACTERS)
        if folded == FOLDED_RUNDLL32:
            return f"the name {name} uses look-alike characters for rundll32.exe"
        if folded.split(".", 1)[0] == FOLDED_RUNDLL32.split(".", 1)[0]:
            return f"the name {name} is rundll32 with a different or extra extension"
        distance = cls._edit_distance(folded, FOLDED_RUNDLL32)
        if distance <= 2:
            plural = "" if distance == 1 else "s"
            return f"the name {name} is {distance} character{plural} away from rundll32.exe"
        return None

# Identifies all the rundll32 processes found in the pool scan and any lookalike processes that are included for checks
    def _find_targets(self, infos: List[ProcessInfo]) -> List[Tuple[ProcessInfo, List[str]]]:
        targets = []
        for info in infos:
            if info.name.lower() == "rundll32.exe":
                targets.append((info, []))
                continue
            lookalike = self._lookalike_reason(info.name)
            if lookalike:
                targets.append((info, [lookalike]))
        return targets





# Network checks start here
# Pulls network info for a network object like the NetScan plugin does
    @classmethod
    def _network_rows(cls, netw_obj) -> List[Tuple[int, Connection]]:
        """Reads one network object the way windows.netscan does, as (owner PID, Connection)."""
        pid = netw_obj.get_owner_pid()
        if pid is None:
            return []
        owner = netw_obj.get_owner_procname()
        owner = owner if isinstance(owner, str) else None
        created = cls._as_datetime(netw_obj.get_create_time())
        if isinstance(netw_obj, network._UDP_ENDPOINT):
            return [
                (pid, Connection("UDP" + ver, laddr, int(netw_obj.Port), "*", 0, "", owner, created))
                for ver, laddr, _ in netw_obj.dual_stack_sockets()
            ]
        if isinstance(netw_obj, network._TCP_ENDPOINT):
            family = netw_obj.get_address_family()
            proto = {network.AF_INET: "TCPv4", network.AF_INET6: "TCPv6"}.get(family, "TCPv?")
            try:
                state = netw_obj.State.description
            except ValueError:
                state = "?"
            return [
                (
                    pid,
                    Connection(
                        proto,
                        netw_obj.get_local_address() or "?",
                        int(netw_obj.LocalPort),
                        netw_obj.get_remote_address() or "?",
                        int(netw_obj.RemotePort),
                        state,
                        owner,
                        created,
                    ),
                )
            ]
        if isinstance(netw_obj, network._TCP_LISTENER):
            return [
                (pid, Connection("TCP" + ver, laddr, int(netw_obj.Port), raddr, 0, "LISTENING", owner, created))
                for ver, laddr, raddr in netw_obj.dual_stack_sockets()
            ]
        return []

# Gets the connections of relevent processes while excluding any connections to processes that might have recycled the same PID
    @staticmethod
    def _process_connections(connections: List[Connection], info: ProcessInfo) -> List[Connection]:
        return [
            conn
            for conn in connections
            if not (conn.owner and conn.owner.lower() != info.name.lower())
            and not (conn.created and info.created and conn.created < info.created)
            and not (conn.created and info.closed and conn.created > info.closed)
        ]





# Formatting of plugin output starts here
# Adds the rule name for any check that flagged something
    @staticmethod
    def _flag_names(entry: Dict[str, Any]) -> List[str]:
        names = set(entry["results"]) | set(entry["cmdline_rules"])
        names |= {hit[0] for hit in entry["pe_hits"]}
        if entry["empty_cmdline"]:
            names.add(EMPTY_CMDLINE_RULE_NAME)
        if entry["cmdline_state"]["status"] == "erased" and not entry["exited"]:
            names.add(CMDLINE_ERASED_RULE_NAME)
        if entry["cmdline_tricks"]:
            names.add(CMDLINE_TRICKS_RULE_NAME)
        if entry["renamed"]:
            names.add(RENAMED_RULE_NAME)
        if Rundll32Scan._wrong_location(entry["image_path"], folder_only=bool(entry["renamed"])):
            names.add(WRONG_LOCATION_RULE_NAME)
        if entry["sideloaded"]:
            names.add(SIDELOAD_RULE_NAME)
        return sorted(names)

# Gets details for command line flags like the length and the buffer
    @staticmethod
    def _describe_cmdline_structure(state: Dict[str, Any]) -> str:
        if state["length"] is None:
            return ""
        zeros = " (text bytes are all zeros)" if state["length"] else ""
        return (
            f"Length={state['length']}, MaximumLength={state['max_length']},"
            f" Buffer=0x{state['buffer']:x}{zeros}"
        )

# Prints strings to explain command line check outputs
    @staticmethod
    def _format_cmdline_state(entry: Dict[str, Any]) -> List[str]:
        state = entry["cmdline_state"]
        if state["status"] == "unavailable":
            return [
                "  Command line: not in memory"
            ]
        if state["status"] == "erased" and entry["exited"]:
            return [
                "  Command line: blank",
                f"    {Rundll32Scan._describe_cmdline_structure(state)}",
            ]
        return []


# Groups the LdrModules test results together and prints explanatory results
    @staticmethod
    def _format_ldr_anomalies(modules: Optional[List[Tuple]]) -> List[str]:
        if modules is None:
            return ["  LdrModules: loader data could not be read"]
        anomalies = Rundll32Scan._ldr_anomalies(modules)
        plural = "" if len(anomalies) == 1 else "s"
        lines = [
            f"  LdrModules: {len(anomalies)} mapped image{plural} not True/True/True",
            f"    {'Base':<18}  {'InLoad':<6}  {'InInit':<6}  {'InMem':<6}  MappedPath",
        ]
        for base, in_load, in_init, in_mem, mapped_path, is_image in anomalies:
            note = "  (program's own image: InInit False is normal)" if is_image else ""
            lines.append(
                f"    {f'0x{base:x}':<18}  {str(in_load):<6}  {str(in_init):<6}"
                f"  {str(in_mem):<6}  {mapped_path}{note}"
            )
        return lines

# Formats the secondary output that is printed below the primary table. The primary table is intended to show quick reference information while the secondary output includes longer info like strings, hexdumps, and offsets
    @staticmethod
    def _format_details(details: List[Dict[str, Any]]) -> str:
        """Builds the secondary output printed below the main table."""
        lines = ["", "_________________________", "", "Potential RunDLL32 Abuse Found in Checks"]
        flagged = [
            entry
            for entry in details
            if Rundll32Scan._flag_names(entry)
            or entry["ldr_modules"] is None
            or Rundll32Scan._ldr_anomalies(entry["ldr_modules"])
            or entry["cmdline_state"]["status"] != "ok"
            or entry["parent_cmdline"] is not None
            or entry["connections"]
            or entry["rundll32_pair"]
        ]
        if not flagged:
            lines += ["", "Nothing flagged in any rundll32.exe process."]
        for entry in flagged:
            created = (
                entry["created"].strftime("%Y-%m-%d %H:%M:%S UTC") if entry["created"] else "unknown"
            )
            name = "" if entry["image_name"].lower() == "rundll32.exe" else f" {entry['image_name']}"
            lines += ["", f"PID {entry['pid']}{name} (created {created})"]
            if entry["parent_cmdline"] is not None:
                lines += [
                    "  Suspicious Parent CmdLine:",
                    f"    PPID: {entry['ppid']}",
                    f"    Parent Name: {entry['parent_name']}",
                    f"    Parent Command Line: {entry['parent_cmdline']}",
                ]
            if entry["connections"]:
                lines += Rundll32Scan._format_connections(entry["connections"])
            if entry["rundll32_pair"]:
                lines += Rundll32Scan._format_rundll32_pair(entry["rundll32_pair"])
            if entry["ldr_modules"] is None or Rundll32Scan._ldr_anomalies(entry["ldr_modules"]):
                lines += Rundll32Scan._format_ldr_anomalies(entry["ldr_modules"])
            lines += Rundll32Scan._format_cmdline_state(entry)
            results = entry["results"]
            for rule_name in Rundll32Scan._flag_names(entry):
                if rule_name in PE_HEADER_RULE_NAMES:
                    lines += Rundll32Scan._format_pe_hits(
                        rule_name,
                        [hit for hit in entry["pe_hits"] if hit[0] == rule_name],
                    )
                    continue
                if rule_name == EMPTY_CMDLINE_RULE_NAME:
                    lines += [
                        f"  {rule_name}: no arguments after the program name",
                        f"    PEB command line: {entry['command_line']}",
                    ]
                    continue
                if rule_name == CMDLINE_TRICKS_RULE_NAME:
                    lines += [f"  {rule_name}: {'; '.join(entry['cmdline_tricks'])}"]
                    lines += [
                        f"    PEB command line: {entry['command_line']}",
                        f"    Written the usual way: {entry['normalized_cmdline']}",
                    ]
                    continue
                if rule_name == RENAMED_RULE_NAME:
                    lines.append(f"  {rule_name}: a copy of rundll32.exe under another name")
                    lines += [f"    {reason[0].upper()}{reason[1:]}" for reason in entry["renamed"]]
                    continue
                if rule_name == WRONG_LOCATION_RULE_NAME:
                    what = "the renamed copy" if entry["renamed"] else "rundll32.exe"
                    lines += [
                        f"  {rule_name}: {what} is not running from"
                        " \\Windows\\System32 or \\Windows\\SysWOW64",
                        f"    Image path ({entry['image_path_source']}): {entry['image_path']}",
                    ]
                    continue
                if rule_name == SIDELOAD_RULE_NAME:
                    plural = "" if len(entry["sideloaded"]) == 1 else "s"
                    lines.append(
                        f"  {rule_name}: {len(entry['sideloaded'])} DLL{plural} loaded from an"
                        " unusual folder, other than the DLL named on the command line"
                    )
                    lines += [
                        f"    0x{base:x}  {path}  ({reason})"
                        for base, path, reason in entry["sideloaded"]
                    ]
                    continue
                if rule_name == CMDLINE_ERASED_RULE_NAME:
                    lines += [
                        f"  {rule_name}: the PEB command line structure is readable but its"
                        " text is empty, in a process still running at capture time",
                        "    "
                        + Rundll32Scan._describe_cmdline_structure(entry["cmdline_state"]),
                    ]
                    continue
                total, groups = results.get(rule_name, (0, []))
                lines += Rundll32Scan._format_rule_groups(
                    rule_name,
                    total,
                    groups,
                    entry["command_line"],
                    entry["cmdline_buffer"],
                    entry["cmdline_rules"].get(rule_name),
                )
        return "\n".join(lines)

# Formats the secondary output by rule group, with every related flag and address under a single rule heading 
    @staticmethod
    def _format_rule_groups(
        rule_name: str,
        total: int,
        groups: List[Tuple],
        command_line: Optional[str],
        cmdline_buffer: Optional[int],
        cmdline_strings: Optional[List[str]],
    ) -> List[str]:

        def is_cmdline_copy(kind: str, hit_text: str) -> bool:
            return bool(command_line) and kind != "hex" and hit_text in command_line

        def copy_starts(kind: str, hit_text: str, addresses: List[int]) -> List[int]:
            """Moves each address from where the match begins back to where that copy
            of the command line begins."""
            char_size = 2 if kind == "UTF-16" else 1
            return [address - char_size * command_line.index(hit_text) for address in addresses]

        def address_lines(addresses: List[int], count: int, cmdline_copy: bool) -> List[str]:
            labels = []
            for address in addresses:
                label = f"0x{address:x}"
                if (
                    cmdline_copy
                    and cmdline_buffer is not None
                    and cmdline_buffer <= address < cmdline_buffer + 2 * len(command_line)
                ):
                    label += " (PEB command line buffer)"
                labels.append(label)
            wrapped = textwrap.wrap(
                ", ".join(labels), width=100, initial_indent=" " * 6, subsequent_indent=" " * 6
            )
            if count > len(addresses):
                wrapped.append(f"      ... and {count - len(addresses)} more")
            return wrapped

        plural = "" if total == 1 else "s"
        in_cmdline = bool(cmdline_strings)
        # Which of the rule's strings matched the command line, e.g. ($ordinal_export, $user_writable_folder)
        matched = f" ({', '.join(cmdline_strings)})" if in_cmdline else ""
        if total and in_cmdline:
            summary = f"{total} memory location{plural}, also matched in the PEB command line{matched}"
        elif total:
            summary = f"{total} memory location{plural}"
        else:
            summary = f"matched in the PEB command line{matched}"
        lines = [f"  {rule_name}: {summary}"]
        if in_cmdline or any(is_cmdline_copy(group[1], group[3]) for group in groups):
            lines.append(f"    PEB command line: {command_line}")

        for identifiers, kind, context, hit_text, addresses, count in groups:
            where = f"{count} location{'' if count == 1 else 's'}"
            if is_cmdline_copy(kind, hit_text):
                lines.append(
                    f"    Copies of the command line in memory ({kind}):"
                    f" {', '.join(identifiers)} matched at {where}, each listed by the"
                    " address where that copy starts"
                )
                lines += address_lines(copy_starts(kind, hit_text, addresses), count, True)
            else:
                lines.append(f"    {context} ({kind})")
                lines.append(f"      {', '.join(identifiers)} matched at {where}")
                lines += address_lines(addresses, count, False)

        shown = sum(group[5] for group in groups)
        if total > shown:
            lines.append(
                f"    ... {total - shown} more location{'' if total - shown == 1 else 's'} with"
                f" other matched text (only the first {Rundll32Scan._MAX_SHOWN_MATCHES} are listed)"
            )
        return lines

# Formats the NetScan output to make it simple to read/analyze
    @staticmethod
    def _format_connections(connections: List[Connection]) -> List[str]:
        lines = [f"  Network connections ({len(connections)} found by netscan, display only):"]
        for conn in sorted(connections, key=lambda conn: (conn.created is None, conn.created or EARLIEST)):
            when = conn.created.strftime("%Y-%m-%d %H:%M:%S UTC") if conn.created else "unknown"
            lines.append(
                f"    {conn.proto:<6} {conn.local_addr}:{conn.local_port} -> {conn.remote_addr}:{conn.remote_port}"
                f"  {conn.state or '-'}  created {when}"
            )
        return lines

# Formats the MZHeader and MZWiped flags so they output the same information that the malfind plugin does
    @staticmethod
    def _format_pe_hits(rule_name: str, hits: List[Tuple]) -> List[str]:
        plural = "" if len(hits) == 1 else "s"
        if rule_name == MZHEADER_RULE_NAME:
            summary = f"{len(hits)} page{plural} starting with an MZ header"
            address_label = "MZ header at"
        else:
            summary = f"{len(hits)} PE header{plural} with the MZ header missing"
            address_label = "PE header at"
        lines = [f"  {rule_name}: {summary}"]
        for _, start_vpn, end_vpn, protection, address, dumps in hits:
            lines += [
                f"    Start VPN: 0x{start_vpn:x}  End VPN: 0x{end_vpn:x}  Protection: {protection}",
                f"    {address_label}: 0x{address:x}",
            ]
            for label, dump_bytes in dumps:
                lines.append(f"    {label}:")
                hexdump = text_renderer.hex_bytes_as_text(dump_bytes).strip("\n")
                lines += [f"      {line}" for line in hexdump.split("\n")]
        return lines

# Defines the timing and output of the secondary output. Waits until the initial table is printed before printing the secondary output. If the RunDLL32Scan plugin is output to another file type, it keeps the secondary output on the screen and out of the export file 
    @staticmethod
    def _print_details(report: str) -> None:

        sys.stdout.flush()
        stream = sys.stdout if sys.stdout.isatty() else sys.stderr
        print(report, file=stream, flush=True)

    def _wait_for_pending_scans(self, incoming_size: int) -> None:
        while self._pending_scans and (
            self._pending_bytes + incoming_size > self._MAX_PENDING_BYTES
        ):
            concurrent.futures.wait(
                [future for future, _ in self._pending_scans],
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            still_pending = []
            for future, size in self._pending_scans:
                if future.done():
                    self._pending_bytes -= size
                else:
                    still_pending.append((future, size))
            self._pending_scans = still_pending

    def _yara_check(
        self,
        proc: interfaces.objects.ObjectInterface,
        proc_layer_name: str,
        rules,
        executor: concurrent.futures.Executor,
        scan_cache: Dict[bytes, concurrent.futures.Future],
        pe_rules,
        protect_values: Optional[List[int]],
    ) -> Tuple[List[Tuple[int, concurrent.futures.Future, bool]], List[Tuple], bool]:

        #Returns the queued scans, the MZHeader/MZWiped hits, and whether region was examined
        #Regions are read and scanned on worker threads, so YARA runs while Volatility reads the next region. Regions whose contents were already scanned reuse the earlier result
        gig_limit = 1024 * 1024 * 1024  # 1 GB, same limit as windows.vadyarascan
        layer = self.context.layers[proc_layer_name]
        try:
            vads = [
                vad
                for vad in vadinfo.VadInfo.list_vads(proc)
                if vad.get_size() <= gig_limit
            ]
        except exceptions.InvalidAddressException:
            return [], [], False

        futures = []
        pe_hits = []
        examined = False
        for vad in vads:
            start, size = vad.get_start(), vad.get_size()
            file_name = vad.get_file_name()
            file_name = file_name if isinstance(file_name, str) else None

            # MZHeader and MZWiped checks only run on PAGE_EXECUTE_READWRITE regions and PAGE_EXECUTE_WRITECOPY regions without a backing file
            pe_check_protection = None
            if protect_values is not None:
                try:
                    protection = vad.get_protection(protect_values, vadinfo.winnt_protections)
                except exceptions.InvalidAddressException:
                    protection = None
                if protection in self._PE_CHECK_PROTECTIONS and not (
                    protection == "PAGE_EXECUTE_WRITECOPY" and file_name
                ):
                    pe_check_protection = protection

            # Standard system DLLs like those loaded from System32 or SysWOW64 aren't checked for YARA rules like Self_Inject or Reflective_Loader because normal DLLs like kernel32 and ntdll produce a lot of false positives
            system_dll = bool(file_name and SYSTEM_DLL_FOLDERS.search(file_name))
            if system_dll and pe_check_protection is None:
                examined = True
                continue

            try:
                data = layer.read(start, size, pad=True)
            except exceptions.InvalidAddressException:
                continue
            # Skips unused reserved memory since it will be all zeros anyway
            if self._skip_zero_regions and data.count(0) == len(data):
                continue
            examined = True

            if pe_check_protection is not None:
                pe_hits += self._pe_header_check(pe_rules, data, vad, pe_check_protection)
            if system_dll:
                continue

            digest = hashlib.blake2b(data, digest_size=16).digest()
            future = scan_cache.get(digest)
            if future is None:
                self._wait_for_pending_scans(len(data))
                future = executor.submit(self._match_details, rules, data, start)
                scan_cache[digest] = future
                self._pending_scans.append((future, len(data)))
                self._pending_bytes += len(data)
            # Whether a file is behind the region, for rules that only count without one
            futures.append((start, future, file_name is not None))
        return futures, pe_hits, examined

# Finds places where one rundll32 started another rundll32 and returns the parent of the first rundll32 and the children of both rundll32s. Uses the PsScan info already gathered for other checks
    def _rundll32_pairs(
        self, infos: List[ProcessInfo]
    ) -> Dict[Tuple[int, Optional[datetime.datetime]], Dict[str, Any]]:

        def status(info: ProcessInfo) -> str:
            if info.closed is not None:
                return "exited"
            if isinstance(info.time_closed, renderers.UnreadableValue):
                return "status unknown"
            return "still running"

        rundll32s = [info for info in infos if info.name.lower() == "rundll32.exe"]
        pairs = {}
        for first in rundll32s:
            for second in rundll32s:
                if not (first.closed and second.closed and self._started(first, second)):
                    continue

                def children_of(parent: ProcessInfo) -> List[Tuple[int, str, str]]:
                    found = [
                        info for info in infos
                        if info is not second and self._started(parent, info)
                    ]
                    found.sort(key=lambda info: (info.created is None, info.created or EARLIEST))
                    return [(info.pid, info.name, status(info)) for info in found]

                creator = self._find_parent(first, infos)
                pairs[(first.pid, first.created)] = {
                    "creator_pid": first.ppid,
                    "creator_name": creator.name if creator else None,
                    "first": (first.pid, first.name),
                    "second": (second.pid, second.name),
                    "first_children": children_of(first),
                    "second_children": children_of(second),
                }
        return pairs

# Formats the rundll32 pair as a process tree to make analysis/interpretation simpler
    @staticmethod
    def _format_rundll32_pair(pair: Dict[str, Any]) -> List[str]:
        creator = pair["creator_name"] or "(process record not found)"
        lines = [
            "  Rundll32 pair, both exited:",
            f"    PID {pair['creator_pid']} {creator}",
        ]

        def branch(prefix: str, last: bool, text: str) -> str:
            return f"{prefix}{'`-- ' if last else '|-- '}{text}"

        first_pid, first_name = pair["first"]
        second_pid, second_name = pair["second"]
        lines.append(branch("    ", True, f"PID {first_pid} {first_name} (exited)"))
        # The second rundll32 comes first under the first one, then the first one's other children
        under_first = [("second", second_pid, second_name, "exited")] + [
            ("child", pid, name, status) for pid, name, status in pair["first_children"]
        ]
        for index, (kind, pid, name, status) in enumerate(under_first):
            last = index == len(under_first) - 1
            lines.append(branch("        ", last, f"PID {pid} {name} ({status})"))
            if kind == "second":
                prefix = "        " + ("    " if last else "|   ")
                children = pair["second_children"]
                for child_index, (child_pid, child_name, child_status) in enumerate(children):
                    lines.append(
                        branch(
                            prefix,
                            child_index == len(children) - 1,
                            f"PID {child_pid} {child_name} ({child_status})",
                        )
                    )
        return lines

    def _generator(self):
        pe_table_name = intermed.IntermediateSymbolTable.create(
            self.context, self.config_path, "windows", "pe", class_types=pe.class_types
        )
        rules = self._compile_rules()
        pe_rules = self._compile_rules(PE_HEADER_YARA_RULES)
        zero_page = bytes(self._PAGE_SIZE * 16)
        self._skip_zero_regions = not (
            self._matching_rules(rules, zero_page) or self._matching_rules(pe_rules, zero_page)
        )

        kernel = self.context.modules[self.config["kernel"]]
        try:
            protect_values = vadinfo.VadInfo.protect_values(
                self.context, kernel.layer_name, kernel.symbol_table_name
            )
        except (exceptions.InvalidAddressException, ValueError) as excp:
            vollog.warning(f"Cannot read memory protection values, MZHeader and MZWiped checks skipped: {excp}")
            protect_values = None

        all_processes, connections_by_pid = self._pool_scan()
        infos = self._unique_processes(all_processes)
        if any(info.proc.vol.layer_name != kernel.layer_name for info in infos):
            vollog.warning(
                "This dump looks older than Windows 10, which rundll32scan does not support:"
                " process memory checks are skipped and show -"
            )
        # Finds all target processes and flags if no rundll32 processes or renamed copies of rundll32 are found
        targets = self._find_targets(infos)
        if not targets:
            vollog.warning("No rundll32.exe processes or renamed copies of it were found")
            return

        rows = []
        scan_cache: Dict[bytes, concurrent.futures.Future] = {}
        self._pending_scans = []
        self._pending_bytes = 0
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 1)
        for info, renamed in targets:
            proc = info.proc
            pid, ppid = info.pid, info.ppid
            time_created, time_closed = info.time_created, info.time_closed

            parent_cmdline_text = None
            parent_name = "Unknown"
            parent = self._find_parent(info, infos)
            if parent is not None:
                parent_name = parent.name
                parent_cmdline_text = self._parent_cmdline(parent)

            vproc = self._virtual_process(proc)
            proc_layer_name = None
            if vproc is not None:
                try:
                    proc_layer_name = vproc.add_process_layer()
                except exceptions.InvalidAddressException:
                    proc_layer_name = None
            if proc_layer_name is None:
                ldr_modules = None
                yara_scans = []
                pe_hits = []
                memory_examined = False
                cmdline_state = {"status": "unavailable", "text": None, "buffer": None,
                                 "length": None, "max_length": None}
                image_path, image_path_source = None, ""
            else:
                ldr_modules = self._ldrmodules_check(vproc, proc_layer_name, pe_table_name)
                yara_scans, pe_hits, memory_examined = self._yara_check(
                    vproc, proc_layer_name, rules, executor, scan_cache, pe_rules, protect_values
                )
                cmdline_state = self._read_cmdline_state(vproc, proc_layer_name)
                image_path, image_path_source = self._image_path(
                    vproc, proc_layer_name, ldr_modules
                )

            command_line = cmdline_state["text"]
            cmdline_buffer = cmdline_state["buffer"] if command_line is not None else None
            cmdline_tricks = []
            normalized_cmdline = None
            if command_line is None:
                cmdline_rules = {}
                empty_cmdline = False
            else:
                cmdline_rules = self._scan_cmdline(rules, command_line)
                empty_cmdline = self._has_no_arguments(command_line)
                cmdline_tricks = self._spelling_tricks(command_line)
                if cmdline_tricks:
                    normalized_cmdline = self._normalize_cmdline(command_line)
                    for rule_name, strings in self._scan_cmdline(rules, normalized_cmdline).items():
                        cmdline_rules[rule_name] = sorted(set(cmdline_rules.get(rule_name, [])) | set(strings))
            image_name = info.name
            sideloaded = self._sideloaded_modules(
                ldr_modules, command_line, image_path, renamed=bool(renamed)
            )
            connections = self._process_connections(connections_by_pid.get(pid, []), info)

            rows.append(
                [
                    pid,
                    ppid,
                    time_created,
                    time_closed,
                    yara_scans,
                    {
                        "ldr_modules": ldr_modules,
                        "pe_hits": pe_hits,
                        "command_line": command_line,
                        "cmdline_buffer": cmdline_buffer,
                        "cmdline_rules": cmdline_rules,
                        "empty_cmdline": empty_cmdline,
                        "cmdline_state": cmdline_state,
                        "created": info.created,
                        "exited": info.closed is not None,
                        "memory_read": memory_examined,
                        "image_name": image_name,
                        "renamed": renamed,
                        "cmdline_tricks": cmdline_tricks,
                        "normalized_cmdline": normalized_cmdline,
                        "image_path": image_path,
                        "image_path_source": image_path_source,
                        "sideloaded": sideloaded,
                        "connections": connections,
                        "ppid": ppid,
                        "parent_name": parent_name,
                        "parent_cmdline": parent_cmdline_text,
                    },
                ]
            )

        executor.shutdown(wait=True)
        details = []
        for row in rows:
            entry = row.pop()
            entry.update(
                pid=row[0],
                results=self._merge_yara_results(row[4]),
            )
            details.append(entry)
            flags = set(self._flag_names(entry))
            # A flag shows "-" when nothing matched and the data it mostly relies on could not be read. For example the command line could not be read for PathFlags or process memory could not be read for InjectFlags. "No" is displayed when data was read and found clean
            row[4:] = [
                renderers.UnreadableValue()
                if entry["ldr_modules"] is None
                else "Yes" if self._ldr_anomalies(entry["ldr_modules"]) else "No",
                "Yes"
                if flags & PATH_FLAG_RULES
                else renderers.UnreadableValue() if entry["command_line"] is None else "No",
                "Yes"
                if flags & INJECT_FLAG_RULES
                else renderers.UnreadableValue() if not entry["memory_read"] else "No",
            ]

        rows.sort(key=lambda row: (row[0], row[1]))
        details.sort(key=lambda entry: entry["pid"])
        pairs = self._rundll32_pairs(infos)
        for entry in details:
            entry["rundll32_pair"] = pairs.get((entry["pid"], entry["created"]))
        # Prints the table after this long _generator script finishes so that the wordier secondary output appears below the initial table
        atexit.register(self._print_details, self._format_details(details))
        for row in rows:
            yield (0, tuple(row))

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("PPID", int),
                ("TimeCreated", datetime.datetime),
                ("TimeClosed", datetime.datetime),
                ("LdrFlags", str),
                ("PathFlags", str),
                ("InjectFlags", str),
            ],
            self._generator(),
        )
