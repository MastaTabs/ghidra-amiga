package hunk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.io.InputStream;
import java.util.List;

import org.junit.Test;

import hunk.HunkDebugSrc6.CtxKind;
import hunk.HunkDebugSrc6.Function;
import hunk.HunkDebugSrc6.Member;
import hunk.HunkDebugSrc6.Tag;
import hunk.HunkDebugSrc6.TagKind;
import hunk.HunkDebugSrc6.Type;
import hunk.HunkDebugSrc6.Variable;

/**
 * SRC6 blocks of sasc_t.c and sasc_u.c, compiled with SAS/C 6.50 ("sc DEBUG=FULL"). The
 * expected values were checked with SAS/C's dumpobj.
 */
public class HunkDebugSrc6Test {
	private static HunkDebugSrc6 load(String name) throws Exception {
		try (InputStream in = HunkDebugSrc6Test.class.getResourceAsStream(name)) {
			return (HunkDebugSrc6) HunkDebug.decode(in.readAllBytes());
		}
	}

	private static Member member(Tag tag, String name) {
		return tag.getMembers().stream().filter(m -> m.name().equals(name)).findFirst().orElseThrow();
	}

	private static Variable var(List<Variable> list, String name) {
		return list.stream().filter(v -> v.name().equals(name)).findFirst().orElseThrow();
	}

	@Test
	public void testTypes() throws Exception {
		HunkDebugSrc6 info = load("sasc_t_src6.bin");
		assertEquals("work:t.c", info.getSourceFile());

		Variable ub = var(info.getTypedefs(), "UB");
		assertEquals(Type.CHAR, ub.type().basic());
		assertTrue(ub.type().isUnsigned());

		assertEquals(3, info.getTags().size());
		Tag s = info.getTags().get(0);
		assertEquals("S", s.getName());
		assertEquals(TagKind.STRUCT, s.getKind());
		assertEquals(94, s.getSize());
		assertEquals(24, s.getMembers().size());

		Type c = member(s, "c").type();
		assertEquals(Type.CHAR, c.basic());
		assertFalse(c.isUnsigned() || c.isSigned());
		assertTrue(member(s, "sc").type().isSigned());
		Type us = member(s, "us").type();
		assertTrue(us.basic() == Type.SHORT && us.isUnsigned());
		Type l = member(s, "l").type();
		assertTrue(l.basic() == Type.INT && l.isSized() && !l.isUnsigned());
		assertEquals(Type.DOUBLE, member(s, "d").type().basic());
		assertEquals(Type.FLOAT, member(s, "f").type().basic());
		assertEquals(36, member(s, "ld").offset());

		Type vp = member(s, "vp").type();
		assertTrue(vp.pointer());
		assertEquals(Type.VOID, vp.basic());

		Type a = member(s, "a").type();
		assertEquals(1, a.ctx().size());
		assertEquals(CtxKind.ARRAY, a.ctx().get(0).kind());
		assertEquals(3, a.ctx().get(0).length());

		// struct S *next refers to the struct itself
		Type next = member(s, "next").type();
		assertTrue(next.pointer());
		assertSame(s, next.tag());

		// int (*fp)(int)
		Type fp = member(s, "fp").type();
		assertTrue(fp.pointer());
		assertEquals(CtxKind.FUNCTION, fp.ctx().get(0).kind());

		// unsigned bf:3; int bs:5;
		Member bf = member(s, "bf");
		assertEquals(72, bf.offset());
		assertEquals(0, bf.bitOffset());
		assertEquals(3, bf.bitWidth());
		Member bs = member(s, "bs");
		assertEquals(3, bs.bitOffset());
		assertEquals(5, bs.bitWidth());
		assertEquals(0, member(s, "t").bitWidth());

		assertSame(ub, member(s, "t").type().typedef());

		Tag e = member(s, "e").type().tag();
		assertEquals(TagKind.ENUM, e.getKind());
		assertEquals("E", e.getName());
		assertEquals(List.of("E0", "E1"), e.getEnumerators().stream().map(Variable::name).toList());
		assertEquals(5, e.getEnumerators().get(1).offset());
		assertSame(e, info.getTags().get(1));

		Tag u = member(s, "u").type().tag();
		assertEquals(TagKind.UNION, u.getKind());
		assertEquals(4, u.getSize());
		assertEquals(2, u.getMembers().size());

		// char *pa[2]: array of pointers; char (*ap)[4]: pointer to an array
		Type pa = member(s, "pa").type();
		assertFalse(pa.pointer());
		assertEquals(List.of(CtxKind.ARRAY, CtxKind.POINTER), pa.ctx().stream().map(x -> x.kind()).toList());
		Type ap = member(s, "ap").type();
		assertTrue(ap.pointer());
		assertEquals(CtxKind.ARRAY, ap.ctx().get(0).kind());
	}

	@Test
	public void testVariables() throws Exception {
		HunkDebugSrc6 info = load("sasc_t_src6.bin");
		Variable st = var(info.getStatics(), "st");
		assertEquals(HunkDebugSrc6.SC_STATIC, st.storage());
		assertSame(info.getTags().get(0), var(info.getExterns(), "gs").type().tag());
		assertEquals(Type.INT, var(info.getExterns(), "gi").type().basic());

		Function f = info.getFunctions().get(0);
		assertEquals("f", f.name());
		assertEquals(Type.INT, f.returnType().basic());
		assertEquals(List.of("p", "q"), f.params().stream().map(Variable::name).toList());
		Variable q = f.params().get(1);
		assertTrue(q.type().pointer());
		assertTrue(q.isRegister());
		assertEquals(13, q.offset()); // A5
		// a static, two autos and the auto of the inner block
		assertEquals(List.of("sl", "loc", "ps", "inner"), f.locals().stream().map(Variable::name).toList());
		assertSame(info.getTags().get(0), var(f.locals(), "ps").type().tag());
	}

	@Test
	public void testStackVariables() throws Exception {
		HunkDebugSrc6 info = load("sasc_u_src6.bin");
		Function fs = info.getFunctions().get(0);
		assertEquals("fs", fs.name());
		Variable buf = var(fs.locals(), "buf");
		assertEquals(HunkDebugSrc6.SC_AUTO, buf.storage() & 0x2f);
		assertFalse(buf.isRegister());
		assertEquals(-16, buf.offset());
		Variable p = var(fs.locals(), "p");
		assertEquals(-24, p.offset());
		assertNotNull(p.type().tag());

		Function fd = info.getFunctions().get(3);
		assertEquals("fd", fd.name());
		assertEquals(Type.DOUBLE, fd.returnType().basic());
		Variable y = fd.params().get(1);
		assertEquals(HunkDebugSrc6.SC_PARAM, y.storage() & 0x2f);
		assertEquals(12, y.offset());
		assertEquals(Type.FLOAT, y.type().basic());

		Function fp = info.getFunctions().get(4);
		assertTrue(fp.returnType().pointer());
		assertEquals("P", fp.returnType().tag().getName());
		assertNull(fp.returnType().typedef());
	}
}
