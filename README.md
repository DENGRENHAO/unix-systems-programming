# UNIX Systems Programming

Two low-level systems tools written for the Advanced Programming in the UNIX Environment course: an instruction-level debugger built on `ptrace`, and a syscall-interception sandbox built on `LD_PRELOAD`.

## `sdb-debugger/` — instruction-level debugger

A minimal `gdb`-style debugger (~450 lines of C++) that controls a tracee through `ptrace` and disassembles with the **Capstone** engine.

Supported commands:

| Command | Action |
|---|---|
| `load <program>` | Load an ELF and disassemble from the entry point |
| `si` | Single-step one instruction |
| `cont` | Continue to the next breakpoint |
| `break <addr>` / `info break` / `delete <id>` | Manage software breakpoints (`0xCC` injection) |
| `patch <addr> <hex>` | Overwrite bytes in the tracee's memory |
| `syscall` | Stop at the next syscall entry/exit |
| `info reg` | Dump registers |

Implementation details: breakpoints are set by saving the original byte and writing `0xCC` via `PTRACE_POKETEXT`, restored transparently on hit; register state is read through `PTRACE_GETREGS`; instructions are decoded live with Capstone for the disassembly view.

## `syscall-logger/` — LD_PRELOAD syscall sandbox

A launcher (`logger.c`) plus a shared object (`logger_solver.c`) that interposes libc calls to enforce a configurable blacklist, then logs every intercepted call.

- **Intercepted calls**: `fopen`, `fread`, `fwrite`, `connect`, `getaddrinfo`, `system`.
- **Config-driven policy**: `config.txt` declares per-call blacklists (open / read / write / connect / getaddrinfo) with **wildcard matching**, e.g. block `open` on `/bin/*`, block `read` on files named `PRIVATE_KEY`, block `connect` to specific hosts.
- **Mechanism**: `logger` sets `LD_PRELOAD` to the `.so` and `exec`s the target; each interposed function checks the blacklist, blocks or forwards to the real symbol resolved via `dlsym(RTLD_NEXT, ...)`, and records the call.

```bash
./logger config.txt -o trace.log ./target_program args...
```

## Build & Run

Each tool has its own Makefile:

```bash
# debugger (requires libcapstone-dev)
cd sdb-debugger && make
./sdb ./some_program

# syscall logger
cd syscall-logger && make
./logger config.txt -o output.log ./some_program
```

## Context

Assignment work for Advanced Programming in the UNIX Environment at NYCU (Spring 2024), taught by Prof. Chun-Ying Huang; cleaned up and documented for release.
