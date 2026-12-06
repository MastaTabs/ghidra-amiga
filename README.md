# ghidra-amiga
based on [ghidra_amiga_ldr](https://github.com/lab313ru/ghidra_amiga_ldr) by Vladimir Kononovich (No license)
and [ghidra-amiga-whdload](https://github.com/apparentlymart/ghidra-amiga-whdload) by Martin Atkins (MIT license)

see https://github.com/astrelsky/vscode-ghidra-skeleton

## Development
- create `data/amiga_ndk39.gdt` with the `amiga_ndk39.prf` C parser profile (put in `USER_HOME/.ghidra_12.0.1_PUBLIC/parseprofiles`). A few headers have been exluded due to parsing problems, and `pack.h` has been added to the start of the parsed headers to ensure correct struct alignment.

## Debugging
- start Ghidra; add `dist/ghidra_12.0.1_PUBLIC_20260128_ghidra-amiga.zip` as Plugin, restart, Install Extension ...

## Library call analysis
The "Amiga Library Calls" analyzer resolves `jsr -x(a6)` style calls by tracking which library base each register holds:

- Each library gets a memory block named after it (e.g. `dos_library`) laid out like the real library: the jump table below the base address, the library structure (e.g. `DosLibrary`) at the base. A register holding that base address resolves calls through any address register.
- Bases come from `AbsExecBase` (address 4), `OpenLibrary()`/`OldOpenLibrary()`/`OpenResource()` with a constant name, `OpenLibrary()` wrappers (name in a register or on the stack), and variables the base was stored to (absolute or A4-relative small data). Variables are labelled (`DOSBase`, ...) and typed; existing symbols such as `_DOSBase` are used as well.
- Devices with a description (timer, input, console, ramdrive) are tracked through `OpenDevice()`: the base it stores in `io_Device` is followed for IORequests in data/BSS, on the stack, or reached through a pointer variable (e.g. the result of `CreateIORequest()`). Device blocks also get the standard `BeginIO`/`AbortIO` vectors.
- In a library or device binary, its own vector functions run with A6 = its own base and the init function with D0 = its base and A6 = SysBase. The vectors come from the RomTag's auto-init table, or, without auto-init, from the `MakeLibrary()` call in the `rt_Init` code. Calls through its own base go straight to the implementing functions, and library bases the code saves in its own base (e.g. SysBase, DOSBase) become named fields of the base structure (`BaseLib`).
- Bases kept in structure fields (e.g. `global->UtilityBase`) are followed where the program's types say what a register points to: a function parameter (in a register or on the stack, also when kept in a local stack slot), a typed global or small-data variable, or a pointer field of another structure. A field holds the library its name says (`UtilityBase`, `DOSBase`, ... ) or its type points to (`struct DosLibrary *`), or the one stored to it; fields without a name get one. The types come from SAS/C debug information or from you: type a function's parameter as `struct Global *` and re-run the analyzer.
- A function whose callers all pass the same base in A6 starts with that base in A6; small-data programs get the startup code's A4 value at each function entry.
- For small-data programs the learned A4 value is stored as the register value of A4 in the functions that use it (as with "Set Register Values"), so the decompiler shows A4-relative globals by name. An A4 value that is already set to something else is left alone.
- If a variable is never seen being stored, its library is inferred from the offsets called through it and the argument registers set up for those calls.
- Code that belongs to no function (e.g. reached only through jump tables) is analyzed as well.
- Calls whose base stays unknown are guessed only if one library fits; the rest are bookmarked (category "Amiga Library Calls") with the candidates.

Options: one checkbox per library (exec and dos by default), "Auto-detect used libraries" (libraries named in the program, by symbol or inferred from use), "Guess library of unresolved A6 calls" and "Set small-data base register A4". Library blocks created by older versions of the extension do not have a base address; delete them and re-run the analyzer.

### Libraries unknown at import time

The FD/SFD files are read again every time the analyzer runs, so a library can be added to an already imported program:

- Run the script `AmigaAddFdFile.java` (category Amiga) and pick the `.fd` or `.sfd` file. It adds the file to the program's analyzer option "Additional FD/SFD files" and re-runs the analyzer.
- Or enter files and directories (separated by `;`) in that option yourself and run *Analysis > One Shot > Amiga Library Calls*.

A file there replaces the bundled description of the same library. When a file changes, re-running the analyzer updates the library's block: functions are added, renamed and retyped, but names and signatures you set are kept, and the block grows if there is room below it. An FD file does not name its library, so `foo_lib.fd` is taken as foo.library, `foo_dev.fd` as foo.device and `foo_res.fd` as foo.resource. An FD whose `##base` matches a known library describes that library. A comment `* ==libname foo.device` names the library explicitly. A call through a known base to an offset the file does not describe gets a warning bookmark.

## Debug information
The loader reads the `HUNK_DEBUG` blocks of an executable (formats as described at https://amiga-dev.wikidot.com/file-format:hunk):

- `LINE` (SAS/C, DICE, Devpac, BAsm, vasm `-linedebug`) and Devpac's compressed `HCLN`: source line numbers go into Ghidra's source map (Window > Source Files and Transforms, and the listing's "Source Map" field). A pre comment `Source: file.c` marks where each source file's code starts.
- GNU `ZMAGIC` (gcc): the a.out symbol table adds labels for all text, data and bss symbols, including static ones that `HUNK_SYMBOL` lacks. With `-g`, its stabs add functions, static variables and source lines. Real names replace names the loader made up (`it_InitFunc_...`, `LIB_OPEN`, `LibFunc_...`).
- SAS/C 6: `SRC6` (full debug information, `DEBUG=FULL`) names all functions of a unit, including static ones that `HUNK_SYMBOL` lacks. Its structs, unions, enums and typedefs become data types in the `/SAS-C` category (one type per name across all units); global variables get their types (found by their `HUNK_SYMBOL` name, since the linker does not update their debug offsets); functions get their return and parameter types and names, and their stack locals. Parameter registers follow SAS/C's `__regargs` rule (first two integral arguments in D0/D1, first two pointers in A0/A1, the rest on the stack) for `@name` entries and for static functions of units compiled that way; `__asm` functions, whose registers only the source names, keep the signature analysis gives them. Register locals are not applied. `SLIN` tells which source file (e.g. an included header) each `LINE` entry belongs to. `LINE` line numbers carry a stack offset in their top byte, which is masked off. The layouts were worked out with SAS/C 6.50's `dumpobj` and test compiles.
- Other formats (SAS/C `HEAD`, `OPTS`, SAS/C 5 `SRC `, Devpac `HEAD`, BAsm `ODEF`) are recognised and skipped. Debug blocks outside a hunk (SAS/C before the first hunk, gcc after the last) no longer stop loading.

## TODO
