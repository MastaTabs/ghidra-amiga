package hunk;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import ghidra.app.util.bin.BinaryReader;

class HunkOverlayBlock extends HunkBlock {
	private int numLongs;
	private byte[] data;
	
	HunkOverlayBlock(BinaryReader reader, boolean isExecutable) throws HunkParseError {
		super(HunkType.HUNK_OVERLAY, reader);

		parse(reader, isExecutable);
		calcHunkSize(reader);
	}

	@Override
	void parse(BinaryReader reader, boolean isExecutable) throws HunkParseError {
		try {
			numLongs = reader.readNextInt();
			data = reader.readNextByteArray((numLongs + 1) * 4);
		} catch (IOException e) {
			throw new HunkParseError(e);
		}
	}
	
	int getNumLongs() {
		return numLongs;
	}
	
	byte[] getData() {
		return data;
	}
	
	StandardOverlayInfo getStandardOverlayTable() throws HunkParseError {
		return StandardOverlayInfo.parse(data);
	}
	
	int[] getOffsets() throws HunkParseError {
		if (data == null || data.length < 4) {
			return new int[0];
		}
		
		ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);
		int count = buffer.getInt();
		if (count < 0 || ((long) count + 1) * Integer.BYTES > data.length) {
			throw new HunkParseError("Invalid overlay table");
		}
		
		int[] offsets = new int[count];
		for (int i = 0; i < count; ++i) {
			offsets[i] = buffer.getInt();
		}
		
		return offsets;
	}

}
