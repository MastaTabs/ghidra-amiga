package hunk;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;

public class HunkSegment {

	private HunkSegmentBlock segBlock;
//	private HunkSymbolBlock symBlock;
	private List<HunkDebugBlock> dbgBlocks;
	private List<DebugInfo> dbgInfos;
	private List<HunkRelocBlock> relocBlocks;
	private List<HunkSymbolBlock> symbolBlocks;
	private HunkExtBlock extBlock;
	
	private String name;
	private int hunkNum;
	
	HunkSegment() {
		segBlock = null;
//		symBlock = null;
		dbgBlocks = null;
		dbgInfos = null;
		relocBlocks = null;
		extBlock = null;
		
		name = null;
		hunkNum = -1;
	}
	
	HunkType getHunkType() {
		return (segBlock != null) ? segBlock.getHunkType() : HunkType.HUNK_BAD_TYPE;
	}
	
	void setSizeLongs(int sizeLongs) {
		if (segBlock != null) {
			segBlock.setSizeLongs(sizeLongs);
		}
	}
	
	int getSizeLongs() {
		return (segBlock != null) ? segBlock.getSizeLongs() : 0;
	}
	
	HunkSegmentBlock getSegmentBlock() {
		return segBlock;
	}

	HunkRelocBlock[] getRelocBlocks() {
		return (relocBlocks == null) ? null : relocBlocks.toArray(HunkRelocBlock[]::new);
	}

	/** @return the decoded HUNK_DEBUG blocks of this hunk, never null */
	public List<DebugInfo> getDebugInfos() {
		return (dbgInfos == null) ? List.of() : dbgInfos;
	}

	/** @return true for a code hunk, false for data or bss */
	public boolean isCode() {
		return getHunkType() == HunkType.HUNK_CODE;
	}

	/** @return true for a bss hunk */
	public boolean isBss() {
		return getHunkType() == HunkType.HUNK_BSS;
	}

	HunkSymbolBlock[] getSymbolBlocks() {
		return (symbolBlocks == null) ? null : symbolBlocks.toArray(HunkSymbolBlock[]::new);
	}
	
	String getName() {
		return name;
	}
	
	int getHunkNum() {
		return hunkNum;
	}
	
	void setHunkNum(int hunkNum) {
		this.hunkNum = hunkNum;
	}
	
	public final List<XDefinition> getDefinitions() {
		return (extBlock == null) ? null : extBlock.getDefinitions();
	}
	
	public final List<XReference> getReferences() {
		return (extBlock == null) ? null : extBlock.getReferences();
	}

	public void parse(List<HunkBlock> blocks) throws HunkParseError {
		for (HunkBlock block : blocks) {
			if (block.isValidLoadsegBeginHunk()) {
				segBlock = (HunkSegmentBlock)block;
			} else if (block.getHunkType() == HunkType.HUNK_NAME) {
				name = ((HunkNameBlock)block).getName();
			} else if (block.getHunkType() == HunkType.HUNK_SYMBOL) {
				if (symbolBlocks == null) {
					symbolBlocks = new ArrayList<>();
				}
				
				symbolBlocks.add((HunkSymbolBlock)block);
			} else if (block.getHunkType() == HunkType.HUNK_DEBUG) {
				if (dbgBlocks == null) {
					dbgBlocks = new ArrayList<>();
				}
				
				dbgBlocks.add((HunkDebugBlock)block);
				
				DebugInfo info = HunkDebug.decode(((HunkDebugBlock)block).getData());
				
				if (info != null) {
					if (dbgInfos == null) {
						dbgInfos = new ArrayList<>();
					}
					
					dbgInfos.add(info);
				}
			} else if (block.getHunkType() == HunkType.HUNK_ABSRELOC32 ||
					   block.getHunkType() == HunkType.HUNK_DREL32 ||
					   block.getHunkType() == HunkType.HUNK_DREL16 ||
					   block.getHunkType() == HunkType.HUNK_DREL8 ||
					   block.getHunkType() == HunkType.HUNK_RELOC32SHORT) {
				if (relocBlocks == null) {
					relocBlocks = new ArrayList<>();
				}
				
				relocBlocks.add((HunkRelocBlock)block);
			} else if (block.getHunkType() == HunkType.HUNK_EXT) {
				if (extBlock == null) {
					extBlock = (HunkExtBlock)block;
				} else {
					throw new HunkParseError("Duplicate EXT block in hunk");
				}
			} else {
				throw new HunkParseError("Invalid hunk block");
			}
		}
	}
}
