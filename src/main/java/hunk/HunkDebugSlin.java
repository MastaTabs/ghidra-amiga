package hunk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * SAS/C 6 "SLIN": for each entry of the "LINE" block with the same name and base, the
 * source file it belongs to (an index into the file table) and its line number. It tells
 * which lines come from included files.
 */
public class HunkDebugSlin extends DebugInfo {
	/** file index and line number of one LINE entry */
	public record Entry(int fileIndex, int line) {
	}

	private final String sourceFile;
	private final long baseOffset;
	private final List<Entry> entries = new ArrayList<>();
	private final List<String> files = new ArrayList<>();

	HunkDebugSlin(String sourceFile, long baseOffset) {
		super("SLIN");
		this.sourceFile = sourceFile;
		this.baseOffset = baseOffset;
	}

	void add(int fileIndex, int line) {
		entries.add(new Entry(fileIndex, line));
	}

	void addFile(String file) {
		files.add(file);
	}

	public String getSourceFile() {
		return sourceFile;
	}

	public long getBaseOffset() {
		return baseOffset;
	}

	public List<Entry> getEntries() {
		return Collections.unmodifiableList(entries);
	}

	/** @return the file names, by file index */
	public List<String> getFiles() {
		return Collections.unmodifiableList(files);
	}
}
