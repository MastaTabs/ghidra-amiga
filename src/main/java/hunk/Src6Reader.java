package hunk;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import hunk.HunkDebugSrc6.Ctx;
import hunk.HunkDebugSrc6.CtxKind;
import hunk.HunkDebugSrc6.Member;
import hunk.HunkDebugSrc6.Tag;
import hunk.HunkDebugSrc6.TagKind;
import hunk.HunkDebugSrc6.Type;
import hunk.HunkDebugSrc6.Variable;

/**
 * Reads the symbol data of a SAS/C 6 SRC6 block. The layouts follow SAS/C 6.50's dumpobj.
 * <p>
 * The symbol data starts with the offsets of the global info header (GIH) and of the
 * string table, the string table length and "ver6.00". The GIH is a flag byte, the
 * function count, and the offset of each list its flags name: bit 1 tags, bit 2 typedefs,
 * bit 3 statics, bit 4 externs, bit 5 (unknown). The function map follows.
 * <p>
 * Records refer to each other by their offset in the symbol data, and a list's records
 * follow each other (a "next" flag) or are linked by offset. Flags of the records:
 * <ul>
 * <li>ID (name with a type): 1 link, 2 next, 4 aggregate reference, 8 aggregate follows,
 * 0x10 pointer, 0x20 ctx chain follows, 0x40 typedef reference. Then the name, link, the
 * typedef or aggregate reference, attributes and offset.</li>
 * <li>TAG: 1 link, 2 next, 4 a reference to a tag elsewhere. Then the name, link, and
 * attributes and size, or the reference. A struct or union's members follow, or an
 * enum's constants as IDs.</li>
 * <li>MEM (member): 1 aggregate reference, 2 aggregate follows, 4 pointer, 8 ctx chain
 * follows, 0x10 next, 0x20 typedef reference, 0x40 bitfield. Then name, the reference,
 * attributes, the bitfield (bit offset, width) and the offset.</li>
 * <li>CTX: 1 function, 2 pointer, 4 array (a length follows), 8 next.</li>
 * <li>FUNC: two flag bytes; the second: 1 aggregate reference, 2 pointer, 4 ctx chain, 8
 * parameters, 0x10 tags, 0x20 typedefs, 0x40 statics, 0x80 autos (lists that follow in
 * this order); the first: 2 typedef reference. Then the name, the reference,
 * attributes, code offset, frame start, parameter size and register masks.</li>
 * <li>BLK (block): 1 tags, 2 typedefs, 4 statics, 8 (a list), 0x10 autos, 0x20 sub-block,
 * 0x40 next block. Then the offset of its lists, the next block, the sub-block and the
 * line range.</li>
 * </ul>
 */
final class Src6Reader {
	private static final int MAX_DEPTH = 200;
	private static final int MAX_ITEMS = 100000;

	private record Read<T>(T value, int end) {
	}

	private record ListRead<T>(List<T> list, int end) {
		T first() {
			return list.isEmpty() ? null : list.get(0);
		}
	}

	private final ByteBuffer sym;
	private final int strtab;
	private final int strend;
	private final Map<Integer, Read<Tag>> tags = new HashMap<>();
	private final Map<Integer, Read<Variable>> ids = new HashMap<>();
	private final Set<Integer> idsInProgress = new HashSet<>();
	private int depth;

	Src6Reader(ByteBuffer sym) {
		this.sym = sym;
		this.strtab = sym.getInt(4);
		this.strend = strtab + sym.getInt(8);
	}

	void read(HunkDebugSrc6 info) {
		int gih = sym.getInt(0);
		int flags = sym.get(gih) & 0xff;
		int count = (flags & 1) != 0 ? sym.getShort(gih + 1) & 0xffff : 0;
		int p = gih + 3;
		int[] lists = new int[6];
		for (int bit = 1; bit <= 5; bit++) {
			if ((flags & (1 << bit)) != 0) {
				lists[bit] = sym.getInt(p);
				p += 4;
			}
		}
		// keep what could be read when a list is broken
		if (lists[1] != 0) {
			tryRun(() -> info.addTags(tagList(lists[1]).list()));
		}
		if (lists[2] != 0) {
			tryRun(() -> info.addTypedefs(idList(lists[2]).list()));
		}
		if (lists[3] != 0) {
			tryRun(() -> info.addStatics(idList(lists[3]).list()));
		}
		if (lists[4] != 0) {
			tryRun(() -> info.addExterns(idList(lists[4]).list()));
		}

		for (int i = 0; i < count; i++) {
			int mapFlags = sym.get(p) & 0xff;
			int func = sym.getInt(p + 1);
			p += 5;
			int block = -1;
			if ((mapFlags & 0x80) != 0) {
				block = sym.getInt(p);
				p += 4;
			}
			int first = sym.getShort(p) & 0xffff;
			p += 2;
			int last;
			if ((mapFlags & 0x40) != 0) {
				last = sym.getShort(p) & 0xffff;
				p += 2;
			} else {
				last = first + (mapFlags & 0x3f);
			}
			info.add(function(func, block, first, last));
		}
	}

	private static void tryRun(Runnable r) {
		try {
			r.run();
		} catch (RuntimeException e) {
			// a broken list: skip it
		}
	}

	private String string(int offset) {
		int start = strtab + offset;
		if (offset < 0 || start >= strend) {
			return "";
		}
		int end = start;
		while (end < strend && sym.get(end) != 0) {
			end++;
		}
		byte[] b = new byte[end - start];
		sym.get(start, b);
		return new String(b, StandardCharsets.ISO_8859_1);
	}

	private void enter() {
		if (++depth > MAX_DEPTH) {
			depth = 0;
			throw new IllegalStateException("SRC6 records nested too deep");
		}
	}

	// ---- FUNC and BLK

	private HunkDebugSrc6.Function function(int p, int block, int first, int last) {
		int f0 = sym.get(p) & 0xff;
		int f1 = sym.get(p + 1) & 0xff;
		String name = string(sym.getInt(p + 2));
		int q = p + 6;
		int tdef = -1, aggr = -1;
		if ((f0 & 2) != 0) {
			tdef = sym.getInt(q);
			q += 4;
		} else if ((f1 & 1) != 0) {
			aggr = sym.getInt(q);
			q += 4;
		}
		int attr = sym.getInt(q);
		long codeOffset = sym.getInt(q + 4) & 0xffffffffL;
		q += 20; // attributes, code offset, frame start, parameter size, register masks

		Type ret = null;
		List<Variable> params = List.of();
		List<Variable> locals = new ArrayList<>();
		try {
			List<Ctx> ctx = List.of();
			if ((f1 & 4) != 0) {
				ListRead<Ctx> r = ctxList(q);
				ctx = r.list();
				q = r.end();
			}
			ret = new Type(attr, aggr >= 0 ? tagAt(aggr) : null, tdef >= 0 ? idAt(tdef) : null, (f1 & 2) != 0, ctx);
			if ((f1 & 8) != 0) {
				ListRead<Variable> r = idList(q);
				params = r.list();
				q = r.end();
			}
			if ((f1 & 0x10) != 0) {
				q = tagList(q).end();
			}
			if ((f1 & 0x20) != 0) {
				q = idList(q).end();
			}
			if ((f1 & 0x40) != 0) {
				ListRead<Variable> r = idList(q);
				locals.addAll(r.list());
				q = r.end();
			}
			if ((f1 & 0x80) != 0) {
				locals.addAll(idList(q).list());
			}
			if (block >= 0) {
				blocks(block, locals, new HashSet<>());
			}
		} catch (RuntimeException e) {
			// keep the name, address and what was read
		}
		return new HunkDebugSrc6.Function(name, codeOffset, first, last, ret, params, List.copyOf(locals));
	}

	/** collects the statics and autos of a block, its sub-blocks and the blocks after it */
	private void blocks(int p, List<Variable> locals, Set<Integer> seen) {
		while (p >= 0 && seen.add(p) && seen.size() < MAX_ITEMS) {
			enter();
			try {
				int f = sym.get(p) & 0xff;
				int decl = sym.getInt(p + 1);
				int q = p + 5;
				int next = -1, sub = -1;
				if ((f & 0x40) != 0) {
					next = sym.getInt(q);
					q += 4;
				}
				if ((f & 0x20) != 0) {
					sub = sym.getInt(q);
					q += 4;
				}
				q = decl > 0 ? decl : q + 4; // the lists, after the line range
				if ((f & 2) != 0) {
					q = idList(q).end();
				}
				if ((f & 1) != 0) {
					q = tagList(q).end();
				}
				if ((f & 4) != 0) {
					ListRead<Variable> r = idList(q);
					locals.addAll(r.list());
					q = r.end();
				}
				if ((f & 8) != 0) {
					q = idList(q).end();
				}
				if ((f & 0x10) != 0) {
					locals.addAll(idList(q).list());
				}
				if (sub >= 0) {
					blocks(sub, locals, seen);
				}
				p = next;
			} finally {
				depth--;
			}
		}
	}

	// ---- ID

	private Variable idAt(int p) {
		if (idsInProgress.contains(p)) {
			return null; // refers to itself
		}
		return id(p).value();
	}

	private Read<Variable> id(int p) {
		Read<Variable> cached = ids.get(p);
		if (cached != null) {
			return cached;
		}
		enter();
		idsInProgress.add(p);
		try {
			int f = sym.get(p) & 0xff;
			String name = string(sym.getInt(p + 1));
			int q = p + 5;
			if ((f & 1) != 0) {
				q += 4; // link
			}
			int tdef = -1, aggr = -1;
			if ((f & 0x40) != 0) {
				tdef = sym.getInt(q);
				q += 4;
			} else if ((f & 4) != 0) {
				aggr = sym.getInt(q);
				q += 4;
			}
			int attr = sym.getInt(q);
			long offset = sym.getInt(q + 4);
			q += 8;
			List<Ctx> ctx = List.of();
			if ((f & 0x20) != 0) {
				ListRead<Ctx> r = ctxList(q);
				ctx = r.list();
				q = r.end();
			}
			Tag tag = null;
			if ((f & 8) != 0) {
				ListRead<Tag> r = tagList(q);
				tag = r.first();
				q = r.end();
			}
			if (aggr >= 0) {
				tag = tagAt(aggr);
			}
			Variable td = tdef >= 0 ? idAt(tdef) : null;
			Read<Variable> r = new Read<>(new Variable(name, attr, offset, new Type(attr, tag, td, (f & 0x10) != 0, ctx)), q);
			ids.put(p, r);
			return r;
		} finally {
			idsInProgress.remove(p);
			depth--;
		}
	}

	/** a list of IDs: on while the record is linked (1) or followed (2) by another */
	private ListRead<Variable> idList(int p) {
		List<Variable> list = new ArrayList<>();
		int end = p;
		while (list.size() < MAX_ITEMS) {
			Read<Variable> r = id(p);
			list.add(r.value());
			end = r.end();
			int f = sym.get(p) & 0xff;
			if ((f & 1) != 0) {
				p = sym.getInt(p + 5);
			} else if ((f & 2) != 0) {
				p = end;
			} else {
				break;
			}
		}
		return new ListRead<>(list, end);
	}

	// ---- TAG and MEM

	private Tag tagAt(int p) {
		return tag(p).value();
	}

	private Read<Tag> tag(int p) {
		Read<Tag> cached = tags.get(p);
		if (cached != null) {
			return cached;
		}
		enter();
		try {
			int f = sym.get(p) & 0xff;
			int q = p + 1;
			String name = "";
			if ((f & 4) == 0) {
				name = string(sym.getInt(q));
				q += 4;
			}
			if ((f & 1) != 0) {
				q += 4; // link
			}
			if ((f & 4) != 0) {
				// refers to a tag elsewhere
				int target = sym.getInt(q);
				q += 4;
				Read<Tag> r = new Read<>(target != p ? tagAt(target) : null, q);
				tags.put(p, r);
				return r;
			}
			int attr = sym.getInt(q);
			int size = sym.getInt(q + 4);
			q += 8;
			TagKind kind = switch (attr & 0xf) {
				case 1 -> TagKind.UNION;
				case 2 -> TagKind.ENUM;
				default -> TagKind.STRUCT;
			};
			Tag tag = new Tag(p, name, kind, size);
			tags.put(p, new Read<>(tag, q)); // members may point back to it
			if ((attr & 0xe) == 0) {
				if (size != 0) {
					ListRead<Member> r = memberList(q);
					tag.addMembers(r.list());
					q = r.end();
				}
			} else {
				ListRead<Variable> r = idList(q);
				tag.addEnumerators(r.list());
				q = r.end();
			}
			Read<Tag> r = new Read<>(tag, q);
			tags.put(p, r);
			return r;
		} finally {
			depth--;
		}
	}

	/** a list of tags: on while followed by another (2), records may be linked (1) */
	private ListRead<Tag> tagList(int p) {
		List<Tag> list = new ArrayList<>();
		int end = p;
		while (list.size() < MAX_ITEMS) {
			Read<Tag> r = tag(p);
			if (r.value() != null) {
				list.add(r.value());
			}
			end = r.end();
			int f = sym.get(p) & 0xff;
			if ((f & 2) == 0) {
				break;
			}
			p = (f & 1) != 0 ? sym.getInt(p + ((f & 4) == 0 ? 5 : 1)) : end;
		}
		return new ListRead<>(list, end);
	}

	private ListRead<Member> memberList(int p) {
		List<Member> list = new ArrayList<>();
		while (list.size() < MAX_ITEMS) {
			enter();
			try {
				int f = sym.get(p) & 0xff;
				String name = string(sym.getInt(p + 1));
				int q = p + 5;
				int tdef = -1, aggr = -1;
				if ((f & 0x20) != 0) {
					tdef = sym.getInt(q);
					q += 4;
				} else if ((f & 1) != 0) {
					aggr = sym.getInt(q);
					q += 4;
				}
				int attr = sym.getInt(q);
				q += 4;
				int field = -1;
				if ((f & 0x40) != 0) {
					field = sym.getShort(q) & 0xffff;
					q += 2;
				}
				long offset = sym.getInt(q) & 0xffffffffL;
				q += 4;
				List<Ctx> ctx = List.of();
				if ((f & 8) != 0) {
					ListRead<Ctx> r = ctxList(q);
					ctx = r.list();
					q = r.end();
				}
				Tag tag = null;
				if ((f & 2) != 0) {
					ListRead<Tag> r = tagList(q);
					tag = r.first();
					q = r.end();
				}
				if (aggr >= 0) {
					tag = tagAt(aggr);
				}
				Variable td = tdef >= 0 ? idAt(tdef) : null;
				Type type = new Type(attr, tag, td, (f & 4) != 0, ctx);
				list.add(field >= 0 ? new Member(name, type, offset, field >>> 8, field & 0xff)
						: new Member(name, type, offset, 0, 0));
				p = q;
				if ((f & 0x10) == 0) {
					break;
				}
			} finally {
				depth--;
			}
		}
		return new ListRead<>(list, p);
	}

	// ---- CTX

	private ListRead<Ctx> ctxList(int p) {
		List<Ctx> list = new ArrayList<>();
		while (list.size() < MAX_ITEMS) {
			int f = sym.get(p) & 0xff;
			p++;
			if ((f & 4) != 0) {
				list.add(new Ctx(CtxKind.ARRAY, sym.getInt(p)));
				p += 4;
			} else if ((f & 2) != 0) {
				list.add(new Ctx(CtxKind.POINTER, 0));
			} else if ((f & 1) != 0) {
				list.add(new Ctx(CtxKind.FUNCTION, 0));
			}
			if ((f & 8) == 0) {
				break;
			}
		}
		return new ListRead<>(list, p);
	}
}
