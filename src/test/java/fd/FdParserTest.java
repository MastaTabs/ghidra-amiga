package fd;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.io.File;

import org.junit.Test;

import fd.FdParser;

public class FdParserTest {
	@Test
	public void testExecFd() {
		var funcTable = FdParser.readFdFile("data/fd/exec_lib.fd");
		assertEquals(147, funcTable.getFunctions().length);
	}

	@Test
	public void testExecSfd() {
		var funcTable = FdParser.readSfdFile("data/sfd/exec_lib.sfd");
		assertEquals(125, funcTable.getFunctions().length);
		var func = funcTable.getFunctionByName("AVL_FindNextNodeByKey");
		assertNotNull(func);
		assertEquals("exec_library", func.getLib());
		assertEquals(-0x37e, func.getBias());
		assertEquals(3, func.getArgs().size());

		assertEquals("root", func.getArgs().get(0).name);
		assertEquals("CONST struct AVLNode *", func.getArgs().get(0).type);
		assertEquals("a0", func.getArgs().get(0).reg);

		assertEquals("key", func.getArgs().get(1).name);
		assertEquals("APTR", func.getArgs().get(1).type);
		assertEquals("a1", func.getArgs().get(1).reg);

		assertEquals("func", func.getArgs().get(2).name);
		assertEquals("APTR", func.getArgs().get(2).type);
		assertEquals("a2", func.getArgs().get(2).reg);
	}

	@Test
	public void testSfdLibraryBase() {
		var dos = FdParser.readSfdFile("data/sfd/dos_lib.sfd");
		assertEquals("dos_library", dos.getBaseName());
		assertEquals("dos.library", dos.getLibName());
		assertEquals("DOSBase", dos.getBaseVarName());
		assertEquals("struct DosLibrary *", dos.getBaseType());

		var exec = FdParser.readSfdFile("data/sfd/exec_lib.sfd");
		assertEquals("exec.library", exec.getLibName());
		assertEquals("SysBase", exec.getBaseVarName());
		assertEquals("struct ExecBase *", exec.getBaseType());
		assertEquals(-552, exec.getFunctionByName("OpenLibrary").getBias());
	}

	@Test
	public void testDeviceVectors() {
		var timer = FdParser.readSfdFile("data/sfd/timer_lib.sfd");
		assertEquals("timer.device", timer.getLibName());
		assertEquals("BeginIO", timer.getFunctionByBias(-30).getName(false));
		assertEquals("AbortIO", timer.getFunctionByBias(-36).getName(false));
		assertEquals("a1", timer.getFunctionByBias(-30).getArgs().get(0).reg);
		assertEquals("AddTime", timer.getFunctionByBias(-42).getName(false));
	}

	@Test
	public void testAllSfdHaveLibraryName() {
		File dir = new File("data/sfd");
		for(var entry : dir.listFiles()) {
			var funcTable = FdParser.readSfdFile(entry.getPath());
			if (funcTable.getLibName() == null) {
				// cia_lib.sfd describes both ciaa.resource and ciab.resource
				assertEquals(entry.getPath(), "cia_lib", funcTable.getBaseName());
				continue;
			}
			assertEquals(entry.getPath(), funcTable.getLibName().replace('.', '_'), funcTable.getBaseName());
		}
	}

	@Test
	public void testAllSfd() {
		File dir = new File("data/sfd");
		for(var entry : dir.listFiles()) {
			var funcTable = FdParser.readSfdFile(entry.getPath());
			assertNotNull(entry.getPath(), funcTable);
		}
	}

	@Test
	public void testFdLibraryName() throws Exception {
		var cia = FdParser.readFile(new File("data/fd/dos_lib.fd"));
		assertEquals("dos.library", cia.getLibName());
		assertEquals("dos_library", cia.getBaseName());
		assertEquals("DOSBase", cia.getBaseVarName());
		assertEquals("dos_library", cia.getFunctions()[0].getLib());

		assertEquals("foo.device", FdParser.libNameFromFdFile("foo_dev.fd"));
		assertEquals("card.resource", FdParser.libNameFromFdFile("card_res.fd"));
		assertEquals("hdwrench.library", FdParser.libNameFromFdFile("hdwrench.fd"));

		File dir = java.nio.file.Files.createTempDirectory("fdtest").toFile();
		File named = new File(dir, "whatever.fd");
		java.nio.file.Files.writeString(named.toPath(), "* ==libname my.device\n##base _MyBase\n##bias 42\nFoo(x)(a0)\n##end\n");
		var my = FdParser.readFile(named);
		assertEquals("my.device", my.getLibName());
		assertEquals(-42, my.getFunctions()[0].getBias());
	}

	@Test
	public void testAdditionalFilesReplaceAndAdd() throws Exception {
		File dir = java.nio.file.Files.createTempDirectory("fdtest").toFile();
		// a new library, and an FD for an SFD library found by its base variable
		java.nio.file.Files.writeString(new File(dir, "new_lib.fd").toPath(), "##base _NewBase\n##bias 30\nNewFunc(a)(d0)\n##end\n");
		java.nio.file.Files.copy(new File("data/sfd/card_lib.sfd").toPath(), new File(dir, "card_lib.sfd").toPath());
		File other = java.nio.file.Files.createTempDirectory("fdtest2").toFile();
		java.nio.file.Files.writeString(new File(other, "cardres_lib.fd").toPath(), "##base _CardResource\n##bias 6\nOnly(x)(a1)\n##end\n");

		var libs = new FdFunctionsInLibs(FdFunctionsInLibs.parsePath(dir.getPath() + ";" + other.getPath()));
		var added = libs.getFunctionTableByLibName("LIBS:new.library");
		assertNotNull(added);
		assertEquals("NewFunc", added.getFunctionByBias(-30).getName(false));

		var card = libs.getFunctionTableByLibName("card.resource");
		assertNotNull(card);
		assertEquals("card_resource", card.getBaseName());
		assertEquals(1, card.getFunctions().length); // the later FD replaced the SFD
		assertEquals("Only", card.getFunctionByBias(-6).getName(false));
	}
}
