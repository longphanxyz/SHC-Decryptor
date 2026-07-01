![SHC-Decryptor banner](./assets/shc-decryptor-banner.png)

# SHC-Decryptor

SHC-Decryptor is a small command-line tool for recovering shell scripts packed with
SHC. It runs the target briefly, pauses it, then tries to recover the decrypted
shell source from `/proc/<pid>/cmdline` and `/proc/<pid>/fd/*`.

The project is intentionally simple and does not include unrelated shell
deobfuscators, static scanners, FD dumpers, base64 decoders, or multi-layer
decrypt logic.

## Features

- SHC-only runtime recovery through `/proc/<pid>/cmdline` and `/proc/<pid>/fd/*`
- Priority scan for `fd/0`, `fd/3`, `fd/255`, then the remaining file descriptors
- Direct executable: `./shc-decryptor`
- Installable command: `shc-decryptor`
- Multi-file input with `-f`
- Recursive directory mode with `-r`
- Custom capture delay with `-d`
- Verbose process tracing with `-v`
- Safe output handling with `--force` for overwrites
- Output to `.dec.sh` files or stdout

## Warning

SHC recovery requires executing the input binary. Only run this tool on files you
trust or inside an isolated test environment. Avoid running unknown SHC binaries
as root.

## Installation

Run from a source checkout:

```sh
python3 shc-decryptor --help
```

If the repository is stored on `/sdcard`, Android often mounts that path with
`noexec`, so `./shc-decryptor` may fail with `Permission denied`. In that case,
run it through Python as shown above, or move the repository into a normal
Termux directory such as `$HOME`.

Install as a Python command:

```sh
python3 -m pip install .
shc-decryptor --help
```

## Usage

```text
shc-decryptor [-h] [-f FILES [FILES ...]] [-r RECURSIVE [RECURSIVE ...]]
              [-o OUTPUT] [-d EXECVE_DELAY] [--stdout] [--force] [-v] [--version]
              [positional ...]
```

Examples:

```sh
python3 shc-decryptor -f ./encrypted_script
python3 shc-decryptor -v -d 0.05 -f /system/bin/encrypted_script
python3 shc-decryptor -r ./samples -o ./decoded
python3 shc-decryptor --force -f ./encrypted_script
python3 shc-decryptor --stdout ./encrypted_script
```

By default, output is written next to the input file:

```text
encrypted_script -> encrypted_script.dec.sh
```

## Options

```text
-h, --help
    Show help text.

-f, --file FILE...
    SHC executable file(s) to decrypt.

-r, --recursive DIR...
    Recursively scan directories and try each file.

-o, --output DIR
    Write decoded .dec.sh files into DIR.

-d, --execve-delay SECOND
    Use a fixed delay before pausing the process and reading /proc sources.
    Without this option, SHC-Decryptor tries several short delays automatically.

--stdout
    Print decoded script to stdout. Only valid with one input.

--force
    Overwrite an existing .dec.sh output file.

-v, --verbose
    Print detailed runtime capture steps.

--version
    Print the tool version.
```

## How It Works

Many SHC binaries decrypt the original shell script at runtime and execute it
through a shell command. During that short window, the decrypted source can appear
in the process command line or on inherited/runtime file descriptors such as
`fd/0`, `fd/3`, or `fd/255`. SHC-Decryptor starts a temporary copy of the binary,
waits for a small delay, sends `SIGSTOP`, checks `/proc/<pid>/cmdline`, then scans
`/proc/<pid>/fd/*` for shell-looking content and terminates the process afterward.

## Requirements

- Linux or Android with `/proc`
- Python 3.9+
- Permission to execute and inspect the target process

## License

MIT
