package hunk;

/** A debug block in a format that is not decoded (e.g. SAS/C "HEAD", "SRC6", "SLIN", "OPTS"). */
public class HunkDebugAny extends DebugInfo {
	public HunkDebugAny(String tag) {
		super(tag);
	}
}
