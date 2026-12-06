package hunk;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;

public final class BinFmtHunk {

	public static BinImage loadImage(HunkBlockFile hbf, MessageLog log) {
		return loadImage(hbf, null, log);
	}
	
	public static BinImage loadImage(HunkBlockFile hbf, ByteProvider provider, MessageLog log) {
		try {
			HunkLoadSegFile lsf = new HunkLoadSegFile();
			lsf.parseBlockFile(hbf);
			return createImageFromLoadSegFile(lsf, provider);
		} catch (HunkParseError e) {
			log.appendException(e);
			return null;
		}
	}
	
	private static BinImage createImageFromLoadSegFile(HunkLoadSegFile lsf, ByteProvider provider) throws HunkParseError {
		BinImage bi = new BinImage();
		Map<Integer, Segment> segmentsByNum = new HashMap<>();
		HunkOverlayBlock overlayBlock = lsf.getOverlayBlock();
		StandardOverlayInfo standardOverlayTable = (overlayBlock != null) ? overlayBlock.getStandardOverlayTable() : null;
		
		List<HunkSegment> hunkSegments = new ArrayList<>(Arrays.asList(lsf.getSegments()));
		if (provider != null && standardOverlayTable != null) {
			hunkSegments.addAll(Arrays.asList(HunkOverlayModules.createSegments(overlayBlock, provider)));
		}
		
		for (HunkSegment seg : hunkSegments) {
			int size = seg.getSizeLongs() * 4;
			byte[] data;

			HunkSegmentBlock segBlock = seg.getSegmentBlock();
			if (segBlock == null) {
				continue;
			}

			data = segBlock.getData();
			
			SegmentType segType;
			if (seg.getHunkType() == HunkType.HUNK_CODE) {
				segType = SegmentType.SEGMENT_TYPE_CODE;
			} else if (seg.getHunkType() == HunkType.HUNK_DATA) {
				segType = SegmentType.SEGMENT_TYPE_DATA;
			} else if (seg.getHunkType() == HunkType.HUNK_BSS ) {
				segType = SegmentType.SEGMENT_TYPE_BSS;
			} else if (seg.getHunkType() == HunkType.HUNK_SYMBOL) {
				segType = SegmentType.SEGMENT_TYPE_DATA;
			} else {
				throw new HunkParseError(String.format("Unknown Segment Type for BinImage: %d", seg.getHunkType().getValue()));
			}
			
			Segment bs = new Segment(segType, size, data, seg.getHunkNum());
			bs.setSegmentInfo(seg);
			
			if (segmentsByNum.put(seg.getHunkNum(), bs) != null) {
				throw new HunkParseError("Duplicate hunk number");
			}
			
			bi.addSegment(bs);
		}
		
		Segment[] biSegs = bi.getSegments();
		
		for (Segment seg : biSegs) {
			HunkSegment hSeg = seg.getSegmentInfo();
			HunkRelocBlock[] relocBlocks = hSeg.getRelocBlocks();
			HunkSymbolBlock[] symbolBlocks = hSeg.getSymbolBlocks();
			
			if (relocBlocks != null) {
				addHunkRelocs(relocBlocks, seg, segmentsByNum);
			}
			if(symbolBlocks != null) {
				addHunkSymbols(symbolBlocks, seg);
			}
		}
		
		if (provider != null && overlayBlock != null) {
			if (standardOverlayTable != null) {
				bi.addExtraSegment(new Segment(SegmentType.SEGMENT_TYPE_DATA, overlayBlock.getData().length, overlayBlock.getData(), -1, "overlay"));
			} else {
				for (Segment seg : HunkOverlayPayload.createSegments(overlayBlock, provider)) {
					bi.addExtraSegment(seg);
				}
			}
		}
		
		return bi;
	}
	
	private static void addHunkRelocs(HunkRelocBlock[] relocBlocks, Segment seg, Map<Integer, Segment> segmentsByNum) throws HunkParseError {
		for (HunkRelocBlock blk : relocBlocks) {
			for (RelocData r : blk.getRelocs()) {
				int hunkNum = r.getHunkNum();
				Reloc[] offsets = r.getRelocs();
				Segment toSeg = segmentsByNum.get(hunkNum);
				
				if (toSeg == null) {
					throw new HunkParseError("Invalid hunk segment number");
				}
				
				List<Reloc> rl = new ArrayList<>();
				rl.addAll(Arrays.asList(seg.getRelocations(toSeg)));
				rl.addAll(Arrays.asList(offsets));
				
				seg.addRelocations(toSeg, rl);
			}
		}
	}
	
	private static void addHunkSymbols(HunkSymbolBlock[] symbolBlocks, Segment seg) {
		for(HunkSymbolBlock blk: symbolBlocks) {
			for(SymbolData s : blk.getSymbols()) {
				Symbol[] offsets = s.getSymbols();
				Segment toSeg = seg;
				
				List<Symbol> sl = new ArrayList<>();
				sl.addAll(Arrays.asList(seg.getSymbols(toSeg)));
				sl.addAll(Arrays.asList(offsets));
				
				seg.addSymbols(toSeg, sl);
			}
		}
	}
}
