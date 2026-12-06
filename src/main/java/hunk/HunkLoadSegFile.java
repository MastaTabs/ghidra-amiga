package hunk;

import java.util.ArrayList;
import java.util.List;

import generic.stl.Pair;

class HunkLoadSegFile {
	private static class HunkSegmentEntry {
		private final int hunkNum;
		private final HunkHeaderBlock header;
		private final List<HunkBlock> blocks;
		
		HunkSegmentEntry(int hunkNum, HunkHeaderBlock header, List<HunkBlock> blocks) {
			this.hunkNum = hunkNum;
			this.header = header;
			this.blocks = blocks;
		}
	}

	private final List<HunkSegment> segments;
	private HunkOverlayBlock overlayBlock;
	
	HunkLoadSegFile() {
		segments = new ArrayList<>();
		overlayBlock = null;
	}
	
	HunkSegment[] getSegments() {
		return segments.toArray(HunkSegment[]::new);
	}
	
	HunkOverlayBlock getOverlayBlock() {
		return overlayBlock;
	}
	
	void parseBlockFile(HunkBlockFile bf) throws HunkParseError {
		
		if (bf == null) {
			return;
		}
		
		final List<Pair<Integer, HunkBlock>> blocks = bf.getHunkBlocks();
		
		if (blocks == null || blocks.isEmpty()) {
			throw new HunkParseError("No hunk blocks found!");
		}
		
		boolean isUnit = (blocks.get(0).second.getHunkType() == HunkType.HUNK_UNIT) || (blocks.get(0).second.getHunkType() == HunkType.HUNK_CODE);
		
		if (isUnit) {
			parseUnitBlocks(blocks);
			return;
		}
		
		parseLoadSegBlocks(blocks);
	}
	
	private void parseUnitBlocks(List<Pair<Integer, HunkBlock>> blocks) throws HunkParseError {
		List<List<HunkBlock>> first = new ArrayList<>();
		List<HunkBlock> current = null;
		
		for (Pair<Integer, HunkBlock> pair : blocks) {
			HunkBlock block = pair.second;
			
			if (block instanceof HunkUnitBlock) {
				continue;
			}
			
			if (block.getHunkType() == HunkType.HUNK_END) {
				current = null;
			} else {
				if (!(block.isValidLoadsegBeginHunk() || block.isValidLoadsegExtraHunk())) {
					throw new HunkParseError(String.format("Invalid block found: %d", block.getHunkType().getValue()));
				}
				
				if (current == null) {
					current = new ArrayList<>();
					first.add(current);
				}
				
				current.add(block);
			}
		}
		
		List<List<HunkBlock>> second = new ArrayList<>();
		
		for (List<HunkBlock> l : first) {
			List<Long> posSeg = new ArrayList<>();
			
			long off = 0;
			
			for (HunkBlock block : l) {
				if (block.isValidLoadsegBeginHunk()) {
					posSeg.add(off);
				}
				
				off++;
			}
			
			int n = posSeg.size();
			
			if (n == 1) {
				second.add(l);
			} else if (n > 1) {
				List<HunkBlock> newList = null;
				
				for (HunkBlock block : l) {
					if (block.isValidLoadsegBeginHunk()) {
						newList = new ArrayList<>();
						newList.add(block);
						second.add(newList);
					} else if (newList != null) {
						newList.add(block);
					} else {
						throw new HunkParseError("Can't split block list");
					}
				}
			}
		}
		
		for (int i = 0; i < second.size(); ++i) {
			HunkSegment seg = new HunkSegment();
			seg.parse(second.get(i));
			seg.setHunkNum(i);
			segments.add(seg);
		}
	}
	
	private void parseLoadSegBlocks(List<Pair<Integer, HunkBlock>> blocks) throws HunkParseError {
		List<HunkSegmentEntry> entries = new ArrayList<>();
		HunkHeaderBlock currentHeader = null;
		List<HunkBlock> currentBlocks = null;
		List<HunkBlock> lastBlocks = null;
		// debug blocks outside a hunk: SAS/C writes one before the first code hunk, gcc one
		// after the last HUNK_END. LoadSeg skips them; we keep them with a neighbouring hunk.
		List<HunkBlock> pending = new ArrayList<>();
		int nextHunkNum = -1;
		
		for (Pair<Integer, HunkBlock> pair : blocks) {
			HunkBlock block = pair.second;
			
			if (block instanceof HunkHeaderBlock) {
				validateHeaderFullyRead(currentHeader, nextHunkNum);
				currentHeader = (HunkHeaderBlock) block;
				currentBlocks = null;
				nextHunkNum = currentHeader.getFirstHunk();
				continue;
			}
			
			if (block instanceof HunkOverlayBlock) {
				overlayBlock = (HunkOverlayBlock) block;
				validateHeaderFullyRead(currentHeader, nextHunkNum);
				currentHeader = null;
				currentBlocks = null;
				nextHunkNum = -1;
				continue;
			}
			
			if (block.getHunkType() == HunkType.HUNK_END) {
				currentBlocks = null;
				continue;
			}
			
			if (block.getHunkType() == HunkType.HUNK_BREAK) {
				validateHeaderFullyRead(currentHeader, nextHunkNum);
				currentHeader = null;
				currentBlocks = null;
				nextHunkNum = -1;
				continue;
			}
			
			if (currentHeader == null) {
				throw new HunkParseError(String.format("Block %d found outside HUNK_HEADER", block.getHunkType().getValue()));
			}
			
			if (!(block.isValidLoadsegBeginHunk() || block.isValidLoadsegExtraHunk())) {
				throw new HunkParseError(String.format("Invalid block found: %d", block.getHunkType().getValue()));
			}
			
			if (block.isValidLoadsegBeginHunk()) {
				if (nextHunkNum > currentHeader.getLastHunk()) {
					throw new HunkParseError("Too many hunks for HUNK_HEADER");
				}
 				
				currentBlocks = new ArrayList<>();
				entries.add(new HunkSegmentEntry(nextHunkNum++, currentHeader, currentBlocks));
				currentBlocks.add(block);
				currentBlocks.addAll(pending);
				pending.clear();
				lastBlocks = currentBlocks;
				continue;
			} else if (currentBlocks == null) {
				if (block.getHunkType() == HunkType.HUNK_DEBUG) {
					pending.add(block);
				} else if (block.getHunkType() != HunkType.HUNK_SYMBOL) {
					throw new HunkParseError("Loadseg extra hunk found before segment start");
				}
				// symbols outside a hunk (gcc's for its debug sections) have nothing to refer to
				continue;
			}
			
			currentBlocks.add(block);
		}
		if (!pending.isEmpty() && lastBlocks != null) {
			lastBlocks.addAll(pending);
		}
		
		validateHeaderFullyRead(currentHeader, nextHunkNum);
		
		for (HunkSegmentEntry entry : entries) {
			HunkSegment seg = new HunkSegment();
			seg.parse(entry.blocks);
			seg.setHunkNum(entry.hunkNum);
			seg.setSizeLongs(entry.header.getHunkSize(entry.hunkNum));
			segments.add(seg);
		}
	}
	
	private static void validateHeaderFullyRead(HunkHeaderBlock header, int nextHunkNum) throws HunkParseError {
		if (header == null) {
			return;
		}
		
		if (nextHunkNum != header.getLastHunk() + 1) {
			throw new HunkParseError("Can't match hunks to header");
		}
	}
}
