package hunk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Source line numbers of one source file ("LINE", written by SAS/C, DICE, Devpac, BAsm, vasm;
 * or Devpac's compressed "HCLN"). Offsets are within the hunk the block belongs to.
 */
public class HunkDebugLine extends DebugInfo {
	/** a source line starting at an offset in the hunk */
	public record Entry(int line, long offset) {
	}

	private final String sourceFile;
	private final long baseOffset;
	private final List<Entry> entries = new ArrayList<>();

	HunkDebugLine(String tag, String sourceFile, long baseOffset) {
		super(tag);
		this.sourceFile = sourceFile;
		this.baseOffset = baseOffset;
	}

	void add(int line, long offset) {
		entries.add(new Entry(line, offset));
	}

	/** @return the source file name as written by the compiler or assembler */
	public String getSourceFile() {
		return sourceFile;
	}

	/** @return the offset in the hunk where this source file's code starts */
	public long getBaseOffset() {
		return baseOffset;
	}

	public List<Entry> getEntries() {
		return Collections.unmodifiableList(entries);
	}
}
