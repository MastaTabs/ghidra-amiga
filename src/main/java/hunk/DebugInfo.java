package hunk;

/** Decoded contents of a HUNK_DEBUG block. */
public abstract class DebugInfo {
	private final String tag;

	DebugInfo(String tag) {
		this.tag = tag;
	}

	/** @return the format tag, e.g. "LINE", "HCLN", "ZMAGIC" or the block's 4-character id */
	public String getTag() {
		return tag;
	}
}
