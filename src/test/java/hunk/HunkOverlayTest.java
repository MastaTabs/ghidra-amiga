package hunk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertArrayEquals;

import java.nio.ByteBuffer;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.util.Arrays;

import org.junit.Test;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;

public class HunkOverlayTest {
	@Test
	public void testOverlayBlockStopsTopLevelParsing() throws Exception {
		byte[] loadFile = createOverlayLoadFile();
		var provider = new ByteArrayProvider(loadFile);
		var hbf = new HunkBlockFile(new BinaryReader(provider, false), true);
		assertEquals(4, hbf.getHunkBlocks().size());
		assertEquals(HunkType.HUNK_OVERLAY, hbf.getHunkBlocks().get(3).second.getHunkType());
		
		var bi = BinFmtHunk.loadImage(hbf, provider, new MessageLog());
		assertNotNull(bi);
		assertEquals(1, bi.getSegments().length);
		assertEquals(0, bi.getSegments()[0].getNum());
		assertEquals(4, bi.getSegments()[0].getSize());
		assertEquals(1, bi.getExtraSegments().length);
		assertEquals("overlay", bi.getExtraSegments()[0].getName());
		assertEquals(createOverlayPayload().length, bi.getExtraSegments()[0].getSize());
		assertArrayEquals(createOverlayPayload(), bi.getExtraSegments()[0].getData());
	}
	
	@Test
	public void testStandardOverlayTableLoadsOverlayModule() throws Exception {
		byte[] loadFile = createStandardOverlayLoadFile();
		var provider = new ByteArrayProvider(loadFile);
		var hbf = new HunkBlockFile(new BinaryReader(provider, false), true);
		assertEquals(5, hbf.getHunkBlocks().size());
		assertEquals(HunkType.HUNK_OVERLAY, hbf.getHunkBlocks().get(4).second.getHunkType());
		
		var bi = BinFmtHunk.loadImage(hbf, provider, new MessageLog());
		assertNotNull(bi);
		var overlayInfo = StandardOverlayInfo.parse(bi.getExtraSegments()[0].getData());
		assertNotNull(overlayInfo);
		assertEquals(2, overlayInfo.getTreeSize());
		assertEquals(1, overlayInfo.getEntries().length);
		assertEquals(0x80, overlayInfo.getEntries()[0].getFilePosition());
		assertEquals(1, overlayInfo.getEntries()[0].getOverlayLevel());
		assertEquals(1, overlayInfo.getEntries()[0].getInitialHunk());
		assertEquals(2, bi.getSegments().length);
		assertEquals(0, bi.getSegments()[0].getNum());
		assertEquals(1, bi.getSegments()[1].getNum());
		assertEquals(4, bi.getSegments()[1].getSize());
		assertEquals(1, bi.getExtraSegments().length);
		assertEquals("overlay", bi.getExtraSegments()[0].getName());
		assertArrayEquals(createStandardOverlayTable(), bi.getExtraSegments()[0].getData());
		
		var rel = new Relocate(bi);
		var addrs = rel.getSeqAddresses(0x1000);
		var datas = rel.relocate(addrs);
		assertEquals(addrs[1], ByteBuffer.wrap(datas.get(0)).getInt());
		assertEquals(0xdeadbeef, ByteBuffer.wrap(datas.get(1)).getInt());
	}
	
	private static byte[] createOverlayLoadFile() throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		DataOutputStream out = new DataOutputStream(bytes);
		
		out.writeInt(HunkType.HUNK_HEADER.getValue());
		out.writeInt(0);
		out.writeInt(1);
		out.writeInt(0);
		out.writeInt(0);
		out.writeInt(1);
		
		out.writeInt(HunkType.HUNK_CODE.getValue());
		out.writeInt(1);
		out.writeInt(0x12345678);
		out.writeInt(HunkType.HUNK_END.getValue());
		
		out.writeInt(HunkType.HUNK_OVERLAY.getValue());
		out.writeInt(4);
		out.writeInt(1);
		out.writeInt(0x80);
		out.writeInt(0);
		out.writeInt(0x00010002);
		out.writeInt(0x22a52d6c);
		
		while (bytes.size() < 0x80) {
			out.writeByte(0);
		}
		out.write(createOverlayPayload());
		
		return bytes.toByteArray();
	}
	
	private static byte[] createStandardOverlayLoadFile() throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		DataOutputStream out = new DataOutputStream(bytes);
		
		out.writeInt(HunkType.HUNK_HEADER.getValue());
		out.writeInt(0);
		out.writeInt(2);
		out.writeInt(0);
		out.writeInt(0);
		out.writeInt(1);
		
		out.writeInt(HunkType.HUNK_CODE.getValue());
		out.writeInt(1);
		out.writeInt(0);
		out.writeInt(HunkType.HUNK_ABSRELOC32.getValue());
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(0);
		out.writeInt(0);
		out.writeInt(HunkType.HUNK_END.getValue());
		
		out.writeInt(HunkType.HUNK_OVERLAY.getValue());
		byte[] overlayTable = createStandardOverlayTable();
		out.writeInt((overlayTable.length / 4) - 1);
		out.write(overlayTable);
		
		while (bytes.size() < 0x80) {
			out.writeByte(0);
		}
		
		out.writeInt(HunkType.HUNK_HEADER.getValue());
		out.writeInt(0);
		out.writeInt(2);
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(HunkType.HUNK_CODE.getValue());
		out.writeInt(1);
		out.writeInt(0xdeadbeef);
		out.writeInt(HunkType.HUNK_END.getValue());
		out.writeInt(HunkType.HUNK_BREAK.getValue());
		
		return bytes.toByteArray();
	}
	
	private static byte[] createStandardOverlayTable() throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		DataOutputStream out = new DataOutputStream(bytes);
		out.writeInt(2);
		out.writeInt(0);
		out.writeInt(0x80);
		out.writeInt(0);
		out.writeInt(0);
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(1);
		out.writeInt(0);
		return bytes.toByteArray();
	}
	
	private static byte[] createOverlayPayload() throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		DataOutputStream out = new DataOutputStream(bytes);
		byte[] header = new byte[36];
		header[0] = 34;
		header[1] = 0x30;
		header[2] = '-';
		header[3] = 'l';
		header[4] = 'h';
		header[5] = '5';
		header[6] = '-';
		writeLittleEndian(header, 7, 0x100);
		writeLittleEndian(header, 11, 0x200);
		header[19] = 0x20;
		header[20] = 1;
		header[21] = 4;
		header[22] = 't';
		header[23] = 'e';
		header[24] = 's';
		header[25] = 't';
		out.write(header);
		byte[] data = new byte[0x100];
		Arrays.fill(data, (byte) 0x5a);
		out.write(data);
		return bytes.toByteArray();
	}
	
	private static void writeLittleEndian(byte[] buffer, int offset, int value) {
		buffer[offset] = (byte) (value & 0xff);
		buffer[offset + 1] = (byte) ((value >>> 8) & 0xff);
		buffer[offset + 2] = (byte) ((value >>> 16) & 0xff);
		buffer[offset + 3] = (byte) ((value >>> 24) & 0xff);
	}
}
