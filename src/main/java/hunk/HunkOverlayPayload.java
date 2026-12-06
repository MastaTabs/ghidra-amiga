package hunk;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;

final class HunkOverlayPayload {
	private HunkOverlayPayload() {
	}
	
	static Segment[] createSegments(HunkOverlayBlock overlayBlock, ByteProvider provider) throws HunkParseError {
		if (overlayBlock == null || provider == null) {
			return new Segment[0];
		}
		
		long providerLength = getProviderLength(provider);
		int[] offsets = overlayBlock.getOffsets();
		List<Segment> segments = new ArrayList<>();
		
		for (int i = 0; i < offsets.length; ++i) {
			long start = Integer.toUnsignedLong(offsets[i]);
			if (start >= providerLength) {
				continue;
			}
			
			long end = (i + 1 < offsets.length) ? Integer.toUnsignedLong(offsets[i + 1]) : providerLength;
			long detectedEnd = detectLhaEntryEnd(provider, start);
			if (detectedEnd > start && detectedEnd <= providerLength && detectedEnd <= end) {
				end = detectedEnd;
			}
			
			if (end <= start) {
				continue;
			}
			
			try {
				byte[] data = provider.readBytes(start, end - start);
				String name = (offsets.length == 1) ? "overlay" : String.format("overlay_%02d", i);
				segments.add(new Segment(SegmentType.SEGMENT_TYPE_DATA, data.length, data, -1, name));
			} catch (IOException e) {
				throw new HunkParseError(e);
			}
		}
		
		return segments.toArray(Segment[]::new);
	}
	
	private static long getProviderLength(ByteProvider provider) throws HunkParseError {
		return provider.length();
	}
	
	private static long detectLhaEntryEnd(ByteProvider provider, long start) throws HunkParseError {
		try {
			long providerLength = provider.length();
			if (start + 22 > providerLength) {
				return -1;
			}
			
			byte[] header = provider.readBytes(start, 22);
			int headerSize = Byte.toUnsignedInt(header[0]);
			if (headerSize < 22 || start + 2 + headerSize > providerLength) {
				return -1;
			}
			
			if (header[2] != '-' || header[3] != 'l' || header[4] != 'h' || header[6] != '-') {
				return -1;
			}
			
			int compressedSize = ByteBuffer.wrap(header, 7, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
			long end = start + 2L + headerSize + Integer.toUnsignedLong(compressedSize);
			return (end <= providerLength) ? end : -1;
		} catch (IOException e) {
			throw new HunkParseError(e);
		}
	}
}
