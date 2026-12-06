package hunk;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

public final class StandardOverlayInfo {
	public static final class Entry {
		private final int filePosition;
		private final int overlayLevel;
		private final int ordinate;
		private final int initialHunk;
		private final int symbolHunk;
		private final int symbolOffset;
		
		Entry(int filePosition, int overlayLevel, int ordinate, int initialHunk, int symbolHunk, int symbolOffset) {
			this.filePosition = filePosition;
			this.overlayLevel = overlayLevel;
			this.ordinate = ordinate;
			this.initialHunk = initialHunk;
			this.symbolHunk = symbolHunk;
			this.symbolOffset = symbolOffset;
		}
		
		public int getFilePosition() {
			return filePosition;
		}
		
		public int getOverlayLevel() {
			return overlayLevel;
		}
		
		public int getOrdinate() {
			return ordinate;
		}
		
		public int getInitialHunk() {
			return initialHunk;
		}
		
		public int getSymbolHunk() {
			return symbolHunk;
		}
		
		public int getSymbolOffset() {
			return symbolOffset;
		}
	}
	
	private final int treeSize;
	private final List<Entry> entries;
	
	private StandardOverlayInfo(int treeSize, List<Entry> entries) {
		this.treeSize = treeSize;
		this.entries = entries;
	}
	
	public int getTreeSize() {
		return treeSize;
	}
	
	public Entry[] getEntries() {
		return entries.toArray(Entry[]::new);
	}
	
	public static StandardOverlayInfo parse(byte[] data) {
		if (data == null || data.length < Integer.BYTES * 10 || (data.length % Integer.BYTES) != 0) {
			return null;
		}
		
		ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
		int treeSize = buffer.getInt();
		if (treeSize < 2 || ((long) treeSize) * Integer.BYTES > data.length) {
			return null;
		}
		
		for (int i = 1; i < treeSize; ++i) {
			if (buffer.getInt(i * Integer.BYTES) != 0) {
				return null;
			}
		}
		
		int entryLongs = (data.length / Integer.BYTES) - treeSize;
		if (entryLongs <= 0 || (entryLongs % 8) != 0) {
			return null;
		}
		
		buffer.position(treeSize * Integer.BYTES);
		List<Entry> entries = new ArrayList<>();
		while (buffer.remaining() >= 8 * Integer.BYTES) {
			int filePosition = buffer.getInt();
			int reserved0 = buffer.getInt();
			int reserved1 = buffer.getInt();
			int overlayLevel = buffer.getInt();
			int ordinate = buffer.getInt();
			int initialHunk = buffer.getInt();
			int symbolHunk = buffer.getInt();
			int symbolOffset = buffer.getInt();
			
			if (filePosition <= 0 || reserved0 != 0 || reserved1 != 0 || overlayLevel <= 0 || overlayLevel >= treeSize ||
				initialHunk < 0 || symbolHunk < initialHunk || symbolOffset < 0) {
				return null;
			}
			
			entries.add(new Entry(filePosition, overlayLevel, ordinate, initialHunk, symbolHunk, symbolOffset));
		}
		
		return entries.isEmpty() ? null : new StandardOverlayInfo(treeSize, entries);
	}
}
