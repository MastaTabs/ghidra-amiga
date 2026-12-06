package hunk;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * Decodes the contents of HUNK_DEBUG blocks. Their format is defined by the tool that
 * wrote them; see https://amiga-dev.wikidot.com/file-format:hunk. A block that cannot be
 * decoded is returned as {@link HunkDebugAny}: debug information never stops loading.
 */
class HunkDebug {
	private static final int ZMAGIC = 0413;

	/**
	 * @param data the block contents after the longword count
	 * @return the decoded block, or null if it is too short to have a format
	 */
	static DebugInfo decode(byte[] data) {
		if (data == null || data.length < 8) {
			return null;
		}
		ByteBuffer buf = ByteBuffer.wrap(data); // big endian
		try {
			if (buf.getInt(0) == ZMAGIC && data.length >= 12) {
				return decodeStabs(buf);
			}
			String tag = new String(data, 4, 4, StandardCharsets.ISO_8859_1);
			switch (tag) {
				case "LINE":
					return decodeLine(buf);
				case "HCLN":
					return decodeHcln(buf);
				case "SLIN":
					return decodeSlin(buf);
				case "SRC6":
					return decodeSrc6(buf);
				default:
					return new HunkDebugAny(tag);
			}
		} catch (RuntimeException e) {
			return new HunkDebugAny("invalid");
		}
	}

	/** base offset, "LINE", name, then (line, offset from base) pairs */
	private static HunkDebugLine decodeLine(ByteBuffer buf) {
		long base = buf.getInt(0) & 0xffffffffL;
		buf.position(8);
		String name = readName(buf);
		HunkDebugLine info = new HunkDebugLine("LINE", name, base);
		while (buf.remaining() >= 8) {
			// SAS/C keeps a stack pointer offset in the top byte
			int line = buf.getInt() & 0xffffff;
			long offset = buf.getInt() & 0xffffffffL;
			info.add(line, base + offset);
		}
		return info;
	}

	/**
	 * SAS/C 6: base offset, "SLIN", name, entry count, (file index, line) per entry of the
	 * matching LINE block, then the byte length / 4 of the file table and the file names,
	 * each zero terminated.
	 */
	private static HunkDebugSlin decodeSlin(ByteBuffer buf) {
		long base = buf.getInt(0) & 0xffffffffL;
		buf.position(8);
		HunkDebugSlin info = new HunkDebugSlin(readName(buf), base);
		int count = buf.getInt();
		for (int i = 0; i < count; i++) {
			int file = buf.getInt();
			int line = buf.getInt();
			info.add(file, line);
		}
		int tableLongs = buf.getInt();
		int end = Math.min(buf.capacity(), buf.position() + tableLongs * 4);
		StringBuilder sb = new StringBuilder();
		while (buf.position() < end) {
			byte b = buf.get();
			if (b != 0) {
				sb.append((char) (b & 0xff));
			} else if (sb.length() > 0) {
				info.addFile(sb.toString());
				sb.setLength(0);
			}
		}
		return info;
	}

	/**
	 * SAS/C 6 full debug information: base offset, "SRC6", code size, symbol size, name
	 * length in bytes, name, then the symbol data (see {@link Src6Reader}).
	 */
	private static HunkDebugSrc6 decodeSrc6(ByteBuffer buf) {
		long base = buf.getInt(0) & 0xffffffffL;
		long codeSize = buf.getInt(8) & 0xffffffffL;
		int symSize = buf.getInt(12);
		int nameLen = buf.getInt(16);
		byte[] nb = new byte[nameLen];
		buf.get(20, nb);
		int len = 0;
		while (len < nb.length && nb[len] != 0) {
			len++;
		}
		HunkDebugSrc6 info = new HunkDebugSrc6(new String(nb, 0, len, StandardCharsets.ISO_8859_1), base, codeSize);
		ByteBuffer sym = buf.slice(20 + nameLen, Math.min(symSize, buf.capacity() - 20 - nameLen));
		new Src6Reader(sym).read(info);
		return info;
	}

	/**
	 * Devpac compressed line numbers: base offset, "HCLN", name, number of lines, then
	 * per line the line delta and the offset delta, each a byte, or a word if the byte is
	 * 0, or a long if the word is 0.
	 */
	private static HunkDebugLine decodeHcln(ByteBuffer buf) {
		long base = buf.getInt(0) & 0xffffffffL;
		buf.position(8);
		String name = readName(buf);
		HunkDebugLine info = new HunkDebugLine("HCLN", name, base);
		long count = buf.getInt() & 0xffffffffL;
		int line = 0;
		long offset = base;
		for (long i = 0; i < count && buf.hasRemaining(); i++) {
			line += (int) readHclnValue(buf);
			offset += readHclnValue(buf);
			info.add(line, offset);
		}
		return info;
	}

	private static long readHclnValue(ByteBuffer buf) {
		int b = buf.get() & 0xff;
		if (b != 0) {
			return b;
		}
		int w = buf.getShort() & 0xffff;
		if (w != 0) {
			return w;
		}
		return buf.getInt() & 0xffffffffL;
	}

	/** ZMAGIC, symbol table size, string table size, a.out nlist entries, strings */
	private static HunkDebugStabs decodeStabs(ByteBuffer buf) {
		int symSize = buf.getInt(4);
		int strSize = buf.getInt(8);
		int symStart = 12;
		int strStart = symStart + symSize;
		if (symSize < 0 || strSize < 0 || strStart > buf.capacity()) {
			throw new IllegalArgumentException("bad ZMAGIC sizes");
		}
		int strEnd = Math.min(buf.capacity(), strStart + strSize);
		HunkDebugStabs info = new HunkDebugStabs();
		for (int p = symStart; p + 12 <= strStart; p += 12) {
			int strx = buf.getInt(p);
			int type = buf.get(p + 4) & 0xff;
			int other = buf.get(p + 5);
			int desc = buf.getShort(p + 6);
			long value = buf.getInt(p + 8) & 0xffffffffL;
			String name = "";
			if (strx > 0 && strStart + strx < strEnd) {
				int e = strStart + strx;
				while (e < strEnd && buf.get(e) != 0) {
					e++;
				}
				byte[] s = new byte[e - (strStart + strx)];
				buf.get(strStart + strx, s);
				name = new String(s, StandardCharsets.ISO_8859_1);
			}
			info.add(new HunkDebugStabs.Nlist(name, type, other, desc, value));
		}
		return info;
	}

	/** a longword count followed by that many longwords of zero-padded characters */
	private static String readName(ByteBuffer buf) {
		int longs = buf.getInt() & 0xffffff;
		byte[] b = new byte[longs * 4];
		buf.get(b);
		int len = 0;
		while (len < b.length && b[len] != 0) {
			len++;
		}
		return new String(b, 0, len, StandardCharsets.ISO_8859_1);
	}
}
