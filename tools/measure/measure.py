"""Measures the flash, the static RAM and the highest stack use of `nanosignature`.

Run it in this directory:

    uv run --with-requirements requirements.txt measure.py
    uv run --with-requirements requirements.txt measure.py --optimisation 3
    uv run --with-requirements requirements.txt measure.py --check

The script builds one program for each case and runs it in an emulator. Each run examines the result of each program.
`--check` does the same work, but does not print the table.

- Flash: the sections `.text`, `.rodata` and `.data`.
- RAM: the sections `.data` and `.bss`, without the stack.
- Stack: the script fills the stack with a pattern before the start, then finds the lowest byte that changed. Bytes that
  a function reserves at the lowest end of the stack and does not write are not visible. A comparison with the stack
  pointer on 31 December 2026 found at most 36 such bytes.

The measured programs load the key, make the digest of the body, and sign or verify. The buffer of the
caller is static, so it is in the static RAM of all the programs. The difference against the empty program does not
contain it.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_ARCH_RISCV, UC_MODE_MCLASS, UC_MODE_RISCV32, UC_MODE_THUMB, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M4
from unicorn.riscv_const import UC_RISCV_REG_PC, UC_RISCV_REG_SP

DIRECTORY = Path(__file__).resolve().parent
THUMB = "thumbv7em-none-eabihf"
RISCV = "riscv32imc-unknown-none-elf"

# Cargo features, then the programs that are built with them.
BUILDS = [
    ("", ["empty", "known_stack", "sign_secure_element"]),
    ("ecdsa-p256", ["sign_ecdsa_p256", "verify_ecdsa_p256"]),
    ("ed25519", ["sign_ed25519", "verify_ed25519"]),
]
CASES = [
    ("empty", "Empty program"),
    ("sign_ecdsa_p256", "Sign, ECDSA P-256"),
    ("verify_ecdsa_p256", "Verify, ECDSA P-256"),
    ("sign_ed25519", "Sign, Ed25519"),
    ("verify_ed25519", "Verify, Ed25519"),
    ("sign_secure_element", "Sign, external secure element"),
]

# The program `known_stack` has the same number and is compared with the empty program. The margin is for the saved
# registers and the alignment.
KNOWN_STACK = 5000
KNOWN_STACK_MARGIN = 64

PAGE = 0x1000
# The same memory as in `link.ld`.
RAM = 0x2000_0000
RAM_SIZE = 0x1_0000
# No memory is mapped below the stack, thus an overflow stops the emulator with an error.
STACK_TOP = 0x3010_0000
STACK_SIZE = 0x1_0000
PATTERN = 0xA5
TIME_LIMIT = 60 * 1_000_000  # Microseconds.

STATUS = {0: "not finished", 1: "accepted", 2: "refused", 3: "panicked"}


class Program:
    """Program that the compiler made for one case and one target."""

    def __init__(self, path):
        with open(path, "rb") as file:
            elf = ELFFile(file)
            self.thumb = elf["e_machine"] == "EM_ARM"
            self.entry = elf["e_entry"]
            self.symbols = {
                symbol.name: symbol["st_value"] for symbol in elf.get_section_by_name(".symtab").iter_symbols()
            }
            self.sections = {
                section.name: (
                    section["sh_addr"],
                    section["sh_size"],
                    b"" if section["sh_type"] == "SHT_NOBITS" else section.data(),
                )
                for section in elf.iter_sections()
                if section["sh_flags"] & SH_FLAGS.SHF_ALLOC and section["sh_size"]
            }

            # The command `rustc --version` can give the version of a different compiler.
            comments = elf.get_section_by_name(".comment").data().decode().split("\0")
            self.compiler = next(text for text in comments if text.startswith("rustc")).replace(" version", "")

        unknown = self.sections.keys() - {".text", ".rodata", ".data", ".bss"}
        if unknown:
            raise SystemExit(f"{path}: the script does not count the sections {unknown}")

    def size(self, *names):
        return sum(self.sections[name][1] for name in names if name in self.sections)

    def run(self, change=None):
        """Runs the program. Returns the status, the three reported texts, their addresses and the stack use."""
        if self.thumb:
            machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
            stack_pointer, program_counter = UC_ARM_REG_SP, UC_ARM_REG_PC
        else:
            machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
            stack_pointer, program_counter = UC_RISCV_REG_SP, UC_RISCV_REG_PC

        flash = self.sections[".text"][0]
        machine.mem_map(flash, (self.size(".text", ".rodata") + 2 * PAGE) // PAGE * PAGE)
        machine.mem_map(RAM, RAM_SIZE)
        for address, _, data in self.sections.values():
            if data:
                machine.mem_write(address, data)
        if change:
            machine.mem_write(*change)

        machine.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
        machine.mem_write(STACK_TOP - STACK_SIZE, bytes([PATTERN]) * STACK_SIZE)
        machine.reg_write(stack_pointer, STACK_TOP)

        end = self.symbols["finished"] & ~1
        try:
            machine.emu_start(self.entry | self.thumb, end, timeout=TIME_LIMIT)
        except UcError as error:
            raise SystemExit(f"emulator error at {machine.reg_read(program_counter):#x}: {error}") from error
        if machine.reg_read(program_counter) & ~1 != end:
            raise SystemExit(f"the program did not finish, it is at {machine.reg_read(program_counter):#x}")

        def words(address, count):
            data = machine.mem_read(address, 4 * count)
            return [int.from_bytes(data[4 * index : 4 * index + 4], "little") for index in range(count)]

        [status] = words(self.symbols["STATUS"], 1)
        report = words(self.symbols["REPORT"], 6)
        texts = [
            bytes(machine.mem_read(address, size)).decode() if size else ""
            for address, size in zip(report[::2], report[1::2])
        ]
        stack = bytes(machine.mem_read(STACK_TOP - STACK_SIZE, STACK_SIZE))
        used = len(stack.lstrip(bytes([PATTERN])))
        return STATUS.get(status, status), texts, report[::2], used


def build(optimisation):
    """Builds the programs. Returns the path of each one, from its target and its name."""
    environment = os.environ | {"CARGO_PROFILE_RELEASE_OPT_LEVEL": optimisation}
    paths = {}
    for features, names in BUILDS:
        command = ["cargo", "build", "--release", "--locked", "--no-default-features", "--features", features]
        command += ["--message-format", "json-render-diagnostics", "--target", THUMB, "--target", RISCV]
        for name in names:
            command += ["--bin", name]
        output = subprocess.run(command, cwd=DIRECTORY, env=environment, stdout=subprocess.PIPE, text=True)
        if output.returncode:
            raise SystemExit("error: the build failed")
        for line in output.stdout.splitlines():
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable"):
                path = Path(message["executable"])
                target = THUMB if THUMB in path.parts else RISCV
                paths[target, message["target"]["name"]] = path
    return paths


def expect(condition, message):
    if not condition:
        raise SystemExit(f"error: {message}")


def check(target, programs, results):
    """Examines the results, so that a program that stopped early cannot give a measurement."""
    for name, (status, *_) in results.items():
        expect(status == "accepted", f"{target}, {name}: {status}")

    known = results["known_stack"][3] - results["empty"][3]
    expect(
        KNOWN_STACK <= known <= KNOWN_STACK + KNOWN_STACK_MARGIN,
        f"{target}: the stack measurement gives {known} bytes for a function that uses {KNOWN_STACK} bytes",
    )

    # The body is the only JSON text in the empty program.
    data = programs["empty"].sections[".rodata"][2]
    body = data[data.index(b'{"') :]
    body = body[: body.index(b"}") + 1]
    digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
    signed = {name: result[1] for name, result in results.items() if name.startswith("sign_")}
    for name, texts in signed.items():
        expect(texts[0] == digest, f"{target}, {name}: Content-Digest is {texts[0]}, not {digest}")
        expect(texts[1] == signed["sign_ed25519"][1], f"{target}, {name}: Signature-Input is {texts[1]}")

    constant = f"sig1=:{base64.b64encode(bytes([0x5A]) * 64).decode()}:"
    expect(signed["sign_secure_element"][2] == constant, f"{target}: the signature of the secure element is different")

    for algorithm in ("ecdsa_p256", "ed25519"):
        expect(
            results[f"verify_{algorithm}"][1] == signed[f"sign_{algorithm}"],
            f"{target}: verify_{algorithm} needs the values {signed[f'sign_{algorithm}']}",
        )
        # One different character in the signature must cause a refusal.
        _, texts, addresses, _ = results[f"verify_{algorithm}"]
        position = len("sig1=:") + 10
        character = b"B" if texts[2][position] == "A" else b"A"
        status, *_ = programs[f"verify_{algorithm}"].run((addresses[2] + position, character))
        expect(status == "refused", f"{target}, verify_{algorithm} with a changed signature: {status}")


def table(target, optimisation, programs, results):
    flags = f", `RUSTFLAGS={os.environ['RUSTFLAGS']}`" if os.environ.get("RUSTFLAGS") else ""
    compiler = programs["empty"].compiler
    print(f"\n`{target}`, `opt-level = {optimisation}`{flags}, {compiler}, {datetime.date.today()}\n")
    print("| Program | Flash | Static RAM | Highest stack | Flash added | Static RAM added | Stack added |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    empty = None
    for name, label in CASES:
        program = programs[name]
        values = [program.size(".text", ".rodata", ".data"), program.size(".data", ".bss"), results[name][3]]
        empty = empty or values
        differences = ["-" if name == "empty" else f"{value - base:+,}" for value, base in zip(values, empty)]
        print("| " + " | ".join([label, *(f"{value:,}" for value in values), *differences]) + " |")


def main():
    parser = argparse.ArgumentParser(description="Measures the flash, the static RAM and the highest stack use.")
    parser.add_argument(
        "--optimisation", choices=["z", "s", "2", "3"], default="z", help="optimisation level (default: z)"
    )
    parser.add_argument("--check", action="store_true", help="examine the programs, but do not print the table")
    arguments = parser.parse_args()

    paths = build(arguments.optimisation)
    for target in (THUMB, RISCV):
        programs = {name: Program(paths[target, name]) for _, names in BUILDS for name in names}
        results = {name: program.run() for name, program in programs.items()}
        check(target, programs, results)
        print(f"{target}: {len(results)} programs are correct", file=sys.stderr)
        if not arguments.check:
            table(target, arguments.optimisation, programs, results)
            known = results["known_stack"][3] - results["empty"][3]
            print(f"\nStack self check: difference of {known:,} bytes for a function that keeps {KNOWN_STACK:,} bytes.")


if __name__ == "__main__":
    main()
