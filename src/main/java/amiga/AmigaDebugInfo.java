package amiga;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.sourcemap.SourceFileManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import hunk.DebugInfo;
import hunk.HunkDebugLine;
import hunk.HunkDebugSlin;
import hunk.HunkDebugSrc6;
import hunk.HunkDebugStabs;
import hunk.HunkDebugStabs.Nlist;
import hunk.HunkSegment;
import hunk.Segment;

/**
 * Applies the debug information of HUNK_DEBUG blocks to the program: source line numbers
 * ("LINE", "HCLN" and GNU stabs) go into the source map, GNU a.out symbols and stabs
 * functions and static variables become labels and functions.
 */
final class AmigaDebugInfo {
	/** a source line starting at an address */
	private record LinePoint(Address addr, SourceFile file, int line) {
	}

	/** names the loader or Ghidra give when nothing better is known */
	private static final java.util.regex.Pattern GENERATED_NAME = java.util.regex.Pattern
			.compile("(it_InitFunc_\\w+|LIB_(OPEN|CLOSE|EXPUNGE|EXTFUNC)|LibFunc_\\d+|(FUN|LAB|DAT|SUB)_\\p{XDigit}+)");

	private final Program program;
	private final FlatProgramAPI fpa;
	private final MessageLog log;
	private final List<LinePoint> lines = new ArrayList<>();
	private final Map<String, SourceFile> sourceFiles = new HashMap<>();
	private int labels;
	private int functions;
	private final Set<String> formats = new LinkedHashSet<>();
	private record Src6Unit(HunkDebugSrc6 info, Address base, int size) {
	}
	private final List<Src6Unit> src6Units = new ArrayList<>();

	private AmigaDebugInfo(FlatProgramAPI fpa, MessageLog log) {
		this.fpa = fpa;
		this.program = fpa.getCurrentProgram();
		this.log = log;
	}

	/**
	 * @param segs the loaded hunks
	 * @param addrs load address of each hunk, by segment id
	 */
	static void apply(Segment[] segs, int[] addrs, FlatProgramAPI fpa, MessageLog log) {
		AmigaDebugInfo d = new AmigaDebugInfo(fpa, log);
		for (Segment seg : segs) {
			HunkSegment info = seg.getSegmentInfo();
			if (info == null) {
				continue;
			}
			Address base = fpa.toAddr(addrs[seg.getId()]);
			for (DebugInfo dbg : info.getDebugInfos()) {
				d.formats.add(dbg.getTag());
				try {
					if (dbg instanceof HunkDebugLine line) {
						d.addLines(line, findSlin(info.getDebugInfos(), line), base, seg.getSize());
					} else if (dbg instanceof HunkDebugSrc6 src6) {
						d.addFunctions(src6, base, seg.getSize());
						d.src6Units.add(new Src6Unit(src6, base, seg.getSize()));
					} else if (dbg instanceof HunkDebugStabs stabs) {
						d.addStabs(stabs, segs, addrs);
					}
				} catch (Exception e) {
					log.appendMsg(String.format("Debug info %s of hunk %d not applied: %s", dbg.getTag(), seg.getNum(),
						e.getMessage()));
				}
			}
		}
		if (d.formats.isEmpty()) {
			return;
		}
		int mapped = d.buildSourceMap();
		if (!d.src6Units.isEmpty()) {
			AmigaSrc6Types types = new AmigaSrc6Types(d.program);
			for (Src6Unit u : d.src6Units) {
				try {
					types.apply(u.info(), u.base(), u.size());
				} catch (Exception e) {
					log.appendMsg(String.format("SAS/C types of %s not applied: %s", u.info().getSourceFile(), e));
				}
			}
			log.appendMsg(String.format("SAS/C debug info: %d data types, %d typed globals, %d function signatures, %d stack locals",
				types.types, types.globals, types.signatures, types.locals));
		}
		log.appendMsg(String.format("Debug info (%s): %d source lines in %d files, %d labels, %d functions",
			String.join(", ", d.formats), mapped, d.program.getSourceFileManager().getMappedSourceFiles().size(),
			d.labels, d.functions));
	}

	// ---- LINE / HCLN

	/** @return the SAS/C SLIN block that gives the source files of this LINE block's entries */
	private static HunkDebugSlin findSlin(List<DebugInfo> infos, HunkDebugLine line) {
		for (DebugInfo dbg : infos) {
			if (dbg instanceof HunkDebugSlin slin && slin.getBaseOffset() == line.getBaseOffset() &&
				slin.getSourceFile().equals(line.getSourceFile()) &&
				slin.getEntries().size() == line.getEntries().size()) {
				return slin;
			}
		}
		return null;
	}

	/**
	 * @return the path of a file named in an SLIN table: the unit's own file, or a file
	 *         relative to the unit's directory unless it is a full Amiga path
	 */
	private static String slinPath(String unit, String file) {
		int sep = Math.max(unit.lastIndexOf('/'), unit.lastIndexOf(':'));
		String dir = sep >= 0 ? unit.substring(0, sep + 1) : "";
		if (unit.substring(sep + 1).equals(file)) {
			return unit;
		}
		return file.indexOf(':') >= 0 || file.startsWith("/") ? file : dir + file;
	}

	private void addLines(HunkDebugLine info, HunkDebugSlin slin, Address hunkBase, int hunkSize) {
		SourceFile file = sourceFile(info.getSourceFile());
		if (file == null) {
			return;
		}
		if (info.getEntries().stream().map(HunkDebugLine.Entry::offset).distinct().count() < 2) {
			return; // all lines at one offset: a module without code (SAS/C writes these with base 0)
		}
		if (info.getBaseOffset() < hunkSize) {
			addSourceComment(hunkBase.add(info.getBaseOffset()), info.getSourceFile());
		}
		List<HunkDebugLine.Entry> entries = info.getEntries();
		for (int i = 0; i < entries.size(); i++) {
			HunkDebugLine.Entry e = entries.get(i);
			if (e.offset() >= hunkSize || e.line() < 0) {
				continue;
			}
			SourceFile entryFile = file;
			if (slin != null) {
				int index = slin.getEntries().get(i).fileIndex();
				if (index >= 0 && index < slin.getFiles().size()) {
					SourceFile f = sourceFile(slinPath(info.getSourceFile(), slin.getFiles().get(index)));
					if (f != null) {
						entryFile = f;
					}
				}
			}
			lines.add(new LinePoint(hunkBase.add(e.offset()), entryFile, e.line()));
		}
	}

	// ---- SAS/C SRC6

	private void addFunctions(HunkDebugSrc6 info, Address hunkBase, int hunkSize) {
		for (HunkDebugSrc6.Function f : info.getFunctions()) {
			long offset = info.getBaseOffset() + f.codeOffset();
			if (offset < hunkSize) {
				addFunction(hunkBase.add(offset), f.name());
			}
		}
	}

	// ---- GNU a.out symbols and stabs

	private void addStabs(HunkDebugStabs info, Segment[] segs, int[] addrs) {
		String dir = null;
		String unit = null;
		SourceFile current = null;
		for (Nlist n : info.getSymbols()) {
			int type = n.baseType();
			switch (type) {
				case HunkDebugStabs.N_TEXT, HunkDebugStabs.N_DATA, HunkDebugStabs.N_BSS -> {
					Address addr = resolve(segs, addrs, type, n.value());
					if (addr != null && isPlainSymbol(n.name())) {
						addLabel(addr, n.name());
					}
				}
				case HunkDebugStabs.N_SO -> {
					// a directory entry ending in '/' followed by the file; an empty name ends the unit
					if (n.name().isEmpty()) {
						unit = null;
						current = null;
					} else if (n.name().endsWith("/")) {
						dir = n.name();
					} else {
						unit = n.name().startsWith("/") || dir == null ? n.name() : dir + n.name();
						current = sourceFile(unit);
						Address addr = resolve(segs, addrs, HunkDebugStabs.N_TEXT, n.value());
						if (addr != null) {
							addSourceComment(addr, unit);
						}
					}
				}
				case HunkDebugStabs.N_SOL -> {
					String inc = n.name().startsWith("/") || dir == null ? n.name() : dir + n.name();
					current = sourceFile(inc);
				}
				case HunkDebugStabs.N_FUN -> {
					// "name:F(type)" global, "name:f(type)" static; an empty name ends the function
					String name = stabName(n.name());
					Address addr = name != null ? resolve(segs, addrs, HunkDebugStabs.N_TEXT, n.value()) : null;
					if (addr != null) {
						addFunction(addr, name);
					}
				}
				case HunkDebugStabs.N_SLINE -> {
					Address addr = resolve(segs, addrs, HunkDebugStabs.N_TEXT, n.value());
					if (addr != null && current != null) {
						lines.add(new LinePoint(addr, current, n.desc() & 0xffff));
					}
				}
				case HunkDebugStabs.N_STSYM, HunkDebugStabs.N_LCSYM -> {
					String name = stabName(n.name());
					int kind = type == HunkDebugStabs.N_STSYM ? HunkDebugStabs.N_DATA : HunkDebugStabs.N_BSS;
					Address addr = resolve(segs, addrs, kind, n.value());
					if (name != null && addr != null) {
						addLabel(addr, name);
					}
				}
				default -> {
					// N_GSYM has no address (the symbol table has it), N_LSYM/N_PSYM/N_RSYM are types and locals
				}
			}
		}
	}

	/** @return the name before the ':' of a stab, or null for an empty one */
	private static String stabName(String stab) {
		int colon = stab.indexOf(':');
		String name = colon >= 0 ? stab.substring(0, colon) : stab;
		return name.isEmpty() ? null : name;
	}

	/** compiler markers and object file names are not worth a label */
	private static boolean isPlainSymbol(String name) {
		return !name.isEmpty() && !name.endsWith(".") && !name.endsWith(".o") && !name.equals("___gnu_compiled_c") &&
			!name.equals("___gnu_compiled_cplusplus");
	}

	/**
	 * @return the address of a text, data or bss offset: in the first hunk of that kind
	 *         that is large enough, or null
	 */
	private Address resolve(Segment[] segs, int[] addrs, int kind, long value) {
		for (Segment seg : segs) {
			HunkSegment info = seg.getSegmentInfo();
			if (info == null) {
				continue;
			}
			boolean match = switch (kind) {
				case HunkDebugStabs.N_TEXT -> info.isCode();
				case HunkDebugStabs.N_BSS -> info.isBss();
				default -> !info.isCode() && !info.isBss();
			};
			if (match && value < Math.max(seg.getSize(), 1)) {
				return fpa.toAddr(addrs[seg.getId()] + value);
			}
			if (match && kind != HunkDebugStabs.N_TEXT && value == seg.getSize()) {
				return fpa.toAddr(addrs[seg.getId()] + value); // end-of-section markers
			}
		}
		return null;
	}

	private void addLabel(Address addr, String name) {
		SymbolTable st = program.getSymbolTable();
		for (Symbol s : st.getSymbols(addr)) {
			if (s.getName().equals(name)) {
				return;
			}
		}
		if (!program.getMemory().contains(addr)) {
			return;
		}
		try {
			Symbol primary = st.getPrimarySymbol(addr);
			boolean generated = primary != null && GENERATED_NAME.matcher(primary.getName()).matches();
			Function func = program.getFunctionManager().getFunctionAt(addr);
			labels++;
			if (generated && func != null) {
				// the real name instead of one the loader made up; the function name is the primary symbol
				func.setName(name, SourceType.IMPORTED);
				return;
			}
			Symbol label = st.createLabel(addr, name, SourceType.IMPORTED);
			if (generated) {
				label.setPrimary();
			}
		} catch (Exception e) {
			log.appendMsg(String.format("Debug info: no label %s at %s: %s", name, addr, e.getMessage()));
		}
	}

	private void addFunction(Address addr, String name) {
		if (!program.getMemory().contains(addr)) {
			return;
		}
		Function func = program.getFunctionManager().getFunctionAt(addr);
		if (func == null) {
			fpa.disassemble(addr);
			Symbol primary = program.getSymbolTable().getPrimarySymbol(addr);
			boolean named = primary != null && primary.getSource() != SourceType.DEFAULT;
			func = fpa.createFunction(addr, named ? null : name);
			if (func == null) {
				return;
			}
			functions++;
		}
		addLabel(addr, name);
	}

	// ---- source map

	/** Amiga paths ("Work:src/foo.c", "foo.c") as absolute paths, as Ghidra requires */
	private SourceFile sourceFile(String path) {
		if (path == null || path.isBlank()) {
			return null;
		}
		return sourceFiles.computeIfAbsent(path, p -> {
			String abs = p.replace('\\', '/');
			int colon = abs.indexOf(':');
			if (colon > 0) {
				abs = abs.substring(0, colon) + "/" + abs.substring(colon + 1);
			}
			if (!abs.startsWith("/")) {
				abs = "/" + abs;
			}
			try {
				return new SourceFile(abs);
			} catch (IllegalArgumentException e) {
				return null;
			}
		});
	}

	private void addSourceComment(Address addr, String file) {
		Listing listing = program.getListing();
		String text = "Source: " + file;
		String old = listing.getComment(CommentType.PRE, addr);
		if (old == null) {
			listing.setComment(addr, CommentType.PRE, text);
		} else if (!old.contains(text)) {
			listing.setComment(addr, CommentType.PRE, old + "\n" + text);
		}
	}

	/**
	 * Each line covers the bytes up to the next line's address. Lines that start at the same
	 * address share the length, which the source map allows.
	 * @return the number of entries added
	 */
	private int buildSourceMap() {
		if (lines.isEmpty()) {
			return 0;
		}
		SourceFileManager sfm = program.getSourceFileManager();
		lines.sort(Comparator.comparing(LinePoint::addr));
		int added = 0;
		Set<SourceFile> registered = new LinkedHashSet<>();
		for (int i = 0; i < lines.size(); i++) {
			LinePoint p = lines.get(i);
			if (i > 0 && lines.get(i - 1).equals(p)) {
				continue;
			}
			long length = 0;
			for (int j = i + 1; j < lines.size(); j++) {
				Address next = lines.get(j).addr();
				if (!next.equals(p.addr())) {
					var block = program.getMemory().getBlock(p.addr());
					if (block != null && block.contains(next)) {
						length = next.subtract(p.addr());
					}
					break;
				}
			}
			try {
				if (registered.add(p.file())) {
					sfm.addSourceFile(p.file());
				}
				sfm.addSourceMapEntry(p.file(), p.line(), p.addr(), length);
				added++;
			} catch (Exception e) {
				// conflicting entry, e.g. a line table that is not sorted by address
			}
		}
		return added;
	}
}
