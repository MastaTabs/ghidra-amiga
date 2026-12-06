package hunk;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;

final class HunkOverlayModules {
	private HunkOverlayModules() {
	}
	
	static HunkSegment[] createSegments(HunkOverlayBlock overlayBlock, ByteProvider provider) throws HunkParseError {
		if (overlayBlock == null || provider == null) {
			return new HunkSegment[0];
		}
		
		StandardOverlayInfo overlayTable = overlayBlock.getStandardOverlayTable();
		if (overlayTable == null) {
			return new HunkSegment[0];
		}
		
		long providerLength = getProviderLength(provider);
		Map<Integer, StandardOverlayInfo.Entry> modules = new LinkedHashMap<>();
		
		for (StandardOverlayInfo.Entry entry : overlayTable.getEntries()) {
			long filePosition = Integer.toUnsignedLong(entry.getFilePosition());
			if (filePosition >= providerLength) {
				throw new HunkParseError("Overlay module offset outside file");
			}
			
			StandardOverlayInfo.Entry prev = modules.putIfAbsent(entry.getFilePosition(), entry);
			if (prev != null && prev.getInitialHunk() != entry.getInitialHunk()) {
				throw new HunkParseError("Overlay module offset reused with different initial hunk");
			}
		}
		
		List<HunkSegment> segments = new ArrayList<>();
		for (StandardOverlayInfo.Entry entry : modules.values()) {
			BinaryReader reader = new BinaryReader(provider, false);
			reader.setPointerIndex(Integer.toUnsignedLong(entry.getFilePosition()));
			
			HunkBlockFile hbf = new HunkBlockFile(reader, true);
			HunkLoadSegFile lsf = new HunkLoadSegFile();
			lsf.parseBlockFile(hbf);
			
			HunkSegment[] moduleSegments = lsf.getSegments();
			if (moduleSegments.length == 0) {
				throw new HunkParseError("Overlay module contains no segments");
			}
			if (moduleSegments[0].getHunkNum() != entry.getInitialHunk()) {
				throw new HunkParseError("Overlay module header does not match overlay table");
			}
			
			for (HunkSegment moduleSegment : moduleSegments) {
				segments.add(moduleSegment);
			}
		}
		
		return segments.toArray(HunkSegment[]::new);
	}
	
	private static long getProviderLength(ByteProvider provider) throws HunkParseError {
		return provider.length();
	}
}
