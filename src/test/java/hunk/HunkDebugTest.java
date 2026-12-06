package hunk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import org.junit.Test;

public class HunkDebugTest {
	@Test
	public void testLine() {
		// SAS/C LINE block (photocd.ld): base 0x5f44, "exit.c", lines 1 at +0 and 2 at +0x27
		byte[] data = HexFormat.of().parseHex("00005f444c494e450000000265786974" + "2e63000000000001000000000000000200000027");
		HunkDebugLine line = (HunkDebugLine) HunkDebug.decode(data);
		assertEquals("LINE", line.getTag());
		assertEquals("exit.c", line.getSourceFile());
		assertEquals(0x5f44, line.getBaseOffset());
		assertEquals(2, line.getEntries().size());
		assertEquals(new HunkDebugLine.Entry(2, 0x5f44 + 0x27), line.getEntries().get(1));
	}

	@Test
	public void testHcln() {
		ByteBuffer b = ByteBuffer.allocate(40);
		b.putInt(0x100).put("HCLN".getBytes(StandardCharsets.US_ASCII));
		b.putInt(1).put("a.s\0".getBytes(StandardCharsets.US_ASCII));
		b.putInt(3);
		b.put((byte) 5).put((byte) 2); // line +5, offset +2 (a zero byte would mean "a word follows")
		b.put((byte) 1).put((byte) 0).putShort((short) 300); // line +1, offset +300 (word)
		b.put((byte) 0).putShort((short) 0).putInt(1000).put((byte) 4); // line +1000 (long), offset +4
		HunkDebugLine line = (HunkDebugLine) HunkDebug.decode(b.array());
		assertEquals("a.s", line.getSourceFile());
		assertEquals(3, line.getEntries().size());
		assertEquals(new HunkDebugLine.Entry(5, 0x102), line.getEntries().get(0));
		assertEquals(new HunkDebugLine.Entry(6, 0x102 + 300), line.getEntries().get(1));
		assertEquals(new HunkDebugLine.Entry(1006, 0x102 + 304), line.getEntries().get(2));
	}

	@Test
	public void testStabs() {
		byte[] strings = "\0main:F1\0g.c\0".getBytes(StandardCharsets.US_ASCII);
		ByteBuffer b = ByteBuffer.allocate(12 + 3 * 12 + strings.length);
		b.putInt(0413).putInt(3 * 12).putInt(strings.length);
		b.putInt(9).put((byte) HunkDebugStabs.N_SO).put((byte) 0).putShort((short) 0).putInt(0x20);
		b.putInt(1).put((byte) HunkDebugStabs.N_FUN).put((byte) 0).putShort((short) 3).putInt(0x24);
		b.putInt(0).put((byte) HunkDebugStabs.N_SLINE).put((byte) 0).putShort((short) 7).putInt(0x2a);
		b.put(strings);
		HunkDebugStabs stabs = (HunkDebugStabs) HunkDebug.decode(b.array());
		assertEquals(3, stabs.getSymbols().size());
		assertEquals("g.c", stabs.getSymbols().get(0).name());
		assertEquals("main:F1", stabs.getSymbols().get(1).name());
		assertEquals(7, stabs.getSymbols().get(2).desc());
		assertEquals(0x2a, stabs.getSymbols().get(2).value());
	}

	@Test
	public void testUnknownAndBrokenBlocksDoNotThrow() {
		byte[] head = HexFormat.of().parseHex("0000000248454144444247563031000000000000");
		assertEquals("HEAD", HunkDebug.decode(head).getTag());
		// LINE whose name length runs past the end
		byte[] broken = HexFormat.of().parseHex("000000004c494e45000000ff");
		assertTrue(HunkDebug.decode(broken) instanceof HunkDebugAny);
	}

	/** a SAS/C 6 SRC6 block with two functions, laid out as SAS/C's dumpobj reads it */
	private static byte[] src6Block() {
		byte[] strings = "\0first\0second\0".getBytes(StandardCharsets.US_ASCII);
		ByteBuffer sym = ByteBuffer.allocate(200);
		int func1 = 20, func2 = 56, gih = 90, strtab = 120;
		sym.putInt(gih).putInt(strtab).putInt(strings.length).put("ver6.00\0".getBytes(StandardCharsets.US_ASCII));
		// FUNC with a typedef reference (flag 0x02): name, tdef, attr, code, frame, parms, regs
		sym.position(func1);
		sym.put((byte) 0x02).put((byte) 0x80).putInt(1).putInt(77).putInt(0x11200082).putInt(0x10).putInt(8).putInt(0)
				.putShort((short) 0x7c00).putShort((short) 0);
		// FUNC without type reference
		sym.position(func2);
		sym.put((byte) 0x00).put((byte) 0x08).putInt(7).putInt(0x1200007).putInt(0x40).putInt(4).putInt(4)
				.putShort((short) 0x2000).putShort((short) 0);
		// GIH: function list and an extern list, two functions; then the function map
		sym.position(gih);
		sym.put((byte) 0x11).putShort((short) 2).putInt(0);
		sym.put((byte) 0x04).putInt(func1).putShort((short) 10); // lines 10-14
		sym.put((byte) 0xc0).putInt(func2).putInt(0).putShort((short) 20).putShort((short) 120); // block, lines 20-120
		sym.position(strtab);
		sym.put(strings);
		int symSize = strtab + strings.length;

		byte[] name = "work:x.c\0\0\0\0".getBytes(StandardCharsets.US_ASCII);
		ByteBuffer b = ByteBuffer.allocate(20 + name.length + symSize);
		b.putInt(0x100).put("SRC6".getBytes(StandardCharsets.US_ASCII)).putInt(0x80).putInt(symSize).putInt(name.length)
				.put(name).put(sym.array(), 0, symSize);
		return b.array();
	}

	@Test
	public void testSasCSrc6() {
		HunkDebugSrc6 src6 = (HunkDebugSrc6) HunkDebug.decode(src6Block());
		assertEquals("work:x.c", src6.getSourceFile());
		assertEquals(0x100, src6.getBaseOffset());
		assertEquals(0x80, src6.getCodeSize());
		assertEquals(2, src6.getFunctions().size());
		assertFunction(src6.getFunctions().get(0), "first", 0x10, 10, 14);
		assertFunction(src6.getFunctions().get(1), "second", 0x40, 20, 120);
	}

	private static void assertFunction(HunkDebugSrc6.Function f, String name, long offset, int first, int last) {
		assertEquals(name, f.name());
		assertEquals(offset, f.codeOffset());
		assertEquals(first, f.firstLine());
		assertEquals(last, f.lastLine());
	}

	@Test
	public void testSasCSlin() {
		ByteBuffer b = ByteBuffer.allocate(64);
		b.putInt(0x100).put("SLIN".getBytes(StandardCharsets.US_ASCII)).putInt(2).put("work:x.c".getBytes(StandardCharsets.US_ASCII));
		b.putInt(2).putInt(0).putInt(10).putInt(1).putInt(3);
		b.putInt(3).put("x.c\0x.h\0\0\0\0\0".getBytes(StandardCharsets.US_ASCII));
		HunkDebugSlin slin = (HunkDebugSlin) HunkDebug.decode(java.util.Arrays.copyOf(b.array(), b.position()));
		assertEquals("work:x.c", slin.getSourceFile());
		assertEquals(new HunkDebugSlin.Entry(1, 3), slin.getEntries().get(1));
		assertEquals(java.util.List.of("x.c", "x.h"), slin.getFiles());
	}

	@Test
	public void testLineMasksStackOffset() {
		// SAS/C puts a stack pointer offset in the top byte of the line number
		byte[] data = HexFormat.of().parseHex("000000004c494e45000000016100000005000064000000020000006500000004");
		HunkDebugLine line = (HunkDebugLine) HunkDebug.decode(data);
		assertEquals(new HunkDebugLine.Entry(100, 2), line.getEntries().get(0));
		assertEquals(new HunkDebugLine.Entry(101, 4), line.getEntries().get(1));
	}
}
