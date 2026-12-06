package hunk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * SAS/C 6 "SRC6" symbolic debug information of one compilation unit. Only the function
 * list is decoded: names (including static functions, which HUNK_SYMBOL lacks), code
 * offsets and line ranges.
 */
public class HunkDebugSrc6 extends DebugInfo {
	/** a function: its code starts at the unit's base offset plus {@code codeOffset} */
	public record Function(String name, long codeOffset, int firstLine, int lastLine) {
	}

	private final String sourceFile;
	private final long baseOffset;
	private final long codeSize;
	private final List<Function> functions = new ArrayList<>();

	HunkDebugSrc6(String sourceFile, long baseOffset, long codeSize) {
		super("SRC6");
		this.sourceFile = sourceFile;
		this.baseOffset = baseOffset;
		this.codeSize = codeSize;
	}

	void add(Function f) {
		functions.add(f);
	}

	public String getSourceFile() {
		return sourceFile;
	}

	/** @return the offset in the hunk where this unit's code starts */
	public long getBaseOffset() {
		return baseOffset;
	}

	public long getCodeSize() {
		return codeSize;
	}

	public List<Function> getFunctions() {
		return Collections.unmodifiableList(functions);
	}
}
