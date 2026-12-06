package hunk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * GNU debug block (ZMAGIC): an a.out symbol table, with stabs if compiled with -g.
 * Values of text, data and bss symbols and stabs are offsets within the code, data or
 * bss hunk.
 */
public class HunkDebugStabs extends DebugInfo {
	public static final int N_UNDF = 0x00, N_EXT = 0x01, N_TEXT = 0x04, N_DATA = 0x06, N_BSS = 0x08;
	public static final int N_GSYM = 0x20, N_FUN = 0x24, N_STSYM = 0x26, N_LCSYM = 0x28, N_SLINE = 0x44,
			N_SO = 0x64, N_SOL = 0x84;
	/** mask for stab types: any of these bits set means a debugger entry, not a plain symbol */
	public static final int N_STAB = 0xe0;

	/** one a.out nlist entry */
	public record Nlist(String name, int type, int other, int desc, long value) {
		/** @return the type without the external bit */
		public int baseType() {
			return (type & N_STAB) != 0 ? type : type & ~N_EXT;
		}
	}

	private final List<Nlist> symbols = new ArrayList<>();

	HunkDebugStabs() {
		super("ZMAGIC");
	}

	void add(Nlist n) {
		symbols.add(n);
	}

	public List<Nlist> getSymbols() {
		return Collections.unmodifiableList(symbols);
	}
}
