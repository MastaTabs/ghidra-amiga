package fd;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;

import ghidra.framework.Application;

public class FdParser {
	public static final String EXEC_LIB = "exec_library";
	public static final String DOS_LIB = "dos_library";
	private static final Pattern FUNC_PAT = Pattern.compile("([A-Za-z][_A-Za-z00-9]+)\\((.*?)\\)(?:\\((.*?)\\))?");

	/**
	 * Read an FD or SFD file, chosen by its extension (".sfd" is SFD, anything else FD).
	 * @return the function table, or null if the file cannot be parsed
	 */
	public static FdLibFunctions readFile(File f) {
		return readFile(f, null);
	}

	/**
	 * @param libName for an FD file: the OpenLibrary() name to use instead of the one
	 *        guessed from the file name, or null
	 */
	static FdLibFunctions readFile(File f, String libName) {
		try {
			return f.getName().toLowerCase().endsWith(".sfd") ? readSfd(f) : readFd(f, libName);
		} catch (Exception e) {
			return null;
		}
	}

	/**
	 * Guess the OpenLibrary() name of an FD file, which does not contain it:
	 * "foo_lib.fd" is foo.library, "foo_dev.fd" foo.device, "foo_res.fd" foo.resource,
	 * any other "foo.fd" foo.library.
	 */
	static String libNameFromFdFile(String fileName) {
		String name = fileName.toLowerCase();
		int dot = name.lastIndexOf('.');
		if (dot > 0) {
			name = name.substring(0, dot);
		}
		if (name.endsWith("_lib")) {
			return name.substring(0, name.length() - 4) + ".library";
		}
		if (name.endsWith("_dev")) {
			return name.substring(0, name.length() - 4) + ".device";
		}
		if (name.endsWith("_res")) {
			return name.substring(0, name.length() - 4) + ".resource";
		}
		return name + ".library";
	}

	public static FdLibFunctions readFdFile(String libName) {
		try {
			File f = new File(libName);

			if(!f.exists()) {
				f = new File("fd", libName);
				f = Application.getModuleDataFile(f.getPath()).getFile(false);

				if(!f.exists()) {
					return null;
				}
			}

			return readFd(f);
		} catch(Exception e) {
			return null;
		}
	}

	public static FdLibFunctions readSfdFile(String libName) {
		try {
			File f = new File(libName);

			if(!f.exists()) {
				f = new File("sfd", libName);
				f = Application.getModuleDataFile(f.getPath()).getFile(false);

				if(!f.exists()) {
					return null;
				}
			}

			return readSfd(f);
		} catch(Exception e) {
			return null;
		}
	}

	private static FdLibFunctions readFd(File f) throws Exception {
		return readFd(f, null);
	}

	/** an FD comment naming the library, e.g. "* ==libname hdwrench.library" */
	private static final Pattern FD_LIBNAME = Pattern.compile("^\\*\\s*==libname\\s+(\\S+)");

	private static FdLibFunctions readFd(File f, String libNameOverride) throws Exception {
		FdLibFunctions funcTable = null;
		String origLibName = libNameOverride;

		BufferedReader reader0 = new BufferedReader(new FileReader(f));
		try {
			for (String l = reader0.readLine(); l != null && origLibName == null; l = reader0.readLine()) {
				Matcher m = FD_LIBNAME.matcher(l.strip());
				if (m.find()) {
					origLibName = m.group(1);
				}
			}
		} finally {
			reader0.close();
		}
		// FD files name the base variable but usually not the library: key it like an SFD file would
		if (origLibName == null) {
			origLibName = libNameFromFdFile(f.getName());
		}
		String key = origLibName.replace('.', '_');

		int bias = 0;
		boolean privat = true;

		BufferedReader reader;
		List<String> lines = new ArrayList<String>();

		reader = new BufferedReader(new FileReader(f));
		String _line = reader.readLine();
		while(_line != null) {
			lines.add(_line);
			_line = reader.readLine();
		}
		reader.close();

		for(String line : lines) {
			line = line.strip();

			if(line.length() > 1 && line.charAt(0) != '*') {
				// command
				if(line.charAt(0) == '#' && line.charAt(1) == '#') {
					String cmdLine = line.substring(2);
					String[] cmda = cmdLine.split(" ");
					String cmd = cmda[0];

					if(cmd.equals("base")) {
						funcTable = new FdLibFunctions(key);
						funcTable.setLibName(origLibName);
						funcTable.setBaseVarName(cmda.length > 1 ? cmda[1].replaceFirst("^_+", "") : null);
					} else if(cmd.equals("bias")) {
						bias = -1 * Integer.parseInt(cmda[1]);
					} else if(cmd.equals("private")) {
						privat = true;
					} else if(cmd.equals("public")) {
						privat = false;
					} else if(cmd.equals("end")) {
						break;
					} else {
						return null;
					}
				} else {
					Matcher m = FUNC_PAT.matcher(line);

					if(!m.matches()) {
						throw new Exception("Invalid FD format!");
					}

					String name = m.group(1);

					if(funcTable == null) {
						// Some FD files (e.g. cia_lib.fd) omit the ##base directive;
						// fall back to a name derived from the file name.
						funcTable = new FdLibFunctions(key);
						funcTable.setLibName(origLibName);
					}

					FdFunction func = new FdFunction(key, name, null, bias, privat);

					if(func != null) {
						funcTable.addFunction(func);
					}

					String args = m.group(2);
					String regs = m.group(3) != null ? m.group(3) : "";

					String[] arg = args.replaceAll(",", "/").split("/");
					String[] reg = regs.replaceAll(",", "/").split("/");

					if(arg.length != reg.length) {
						if(arg.length * 2 == reg.length) {
							// 64-bit arguments split across two registers: derive "_hi"/"_lo"
							// names from the original argument names before overwriting them.
							String[] origArg = arg;
							arg = new String[reg.length];

							for(int i = 0; i < origArg.length; ++i) {
								arg[i * 2] = origArg[i] + "_hi";
								arg[i * 2 + 1] = origArg[i] + "_lo";
							}
						} else {
							// Mismatched arg/reg counts that don't fit the simple hi/lo
							// doubling pattern (e.g. a mix of pointer and 64-bit args, as
							// seen in mathieeedoubtrans_lib.fd's IEEEDPSincos). The function
							// and its offset are still valid, so skip attaching per-argument
							// register metadata rather than aborting the whole file parse.
							arg = new String[0];
						}
					}

					if(arg.length > 0 && !arg[0].isEmpty()) {
						for(int i = 0; i < arg.length; ++i) {
							func.addArg(arg[i], null, reg[i].toUpperCase());
						}
					}

					bias -= 6;
				}
			}
		}

		return funcTable;
	}

	// find the last space or tab, searching from 'startSearchAt'
	private static int lastIndexOfSpaceOrTab(String line,int startSearchAt) {
		for(int off = Math.min(startSearchAt, line.length() - 1); off >= 0; --off) {
			if (line.charAt(off) == ' ' || line.charAt(off) == '\t') {
				return off;
			}
		}
		return -1;
	}
	
	private static FdLibFunctions readSfd(File f) throws Exception {
		FdLibFunctions funcTable = null;
		var libname = f.getName();
		libname = libname.substring(0, libname.lastIndexOf('.')); // fallback for cia_lib.sfd

		BufferedReader reader;
		var lines = new ArrayList<String>();

		reader = new BufferedReader(new FileReader(f));
		String tempLine;
		while((tempLine = reader.readLine()) != null) {
			if(tempLine.startsWith("\t"))
				lines.set(lines.size() - 1, lines.get(lines.size() - 1) + tempLine.substring(1));
			else
				lines.add(tempLine);
		}
		reader.close();

		String origLibName = null, baseVarName = null, baseType = null;
		int offset = 0;
		boolean isAlias = false, isVarargs = false;
		for(var line : lines) {
			if(line.startsWith("==")) {
				if(line.startsWith("libname", 2)) {
					origLibName = line.substring(2 + "libname".length() + 1).trim();
					libname = origLibName.replace('.', '_');
				} else if(line.startsWith("basetype", 2))
					baseType = line.substring(2 + "basetype".length() + 1).trim();
				else if(line.startsWith("base", 2))
					baseVarName = line.substring(2 + "base".length() + 1).trim().replaceFirst("^_+", "");
				if(line.startsWith("bias", 2))
					offset = -Integer.parseInt(line.substring(2 + "bias".length() + 1));
				else if(line.startsWith("reserve", 2))
					offset -= Integer.parseInt(line.substring(2 + "reserve".length() + 1)) * 6;
				else if(line.startsWith("varargs", 2))
					isVarargs = true;
				else if(line.startsWith("alias", 2))
					isAlias = true;
				else if(line.startsWith("end", 2))
					break;
			} else {
				// varargs stubs (e.g. "Foo" following "FooA") are client-side wrappers
				// that call the preceding "A" function directly; they do not occupy
				// their own library vector slot, just like aliases.
				if(isAlias || isVarargs)
					offset += 6;
				if(funcTable == null) {
					funcTable = new FdLibFunctions(libname);
					funcTable.setLibName(origLibName);
					funcTable.setBaseVarName(baseVarName);
					funcTable.setBaseType(baseType);
				}
				var paren_arg = line.indexOf('(');
				var paren_reg = line.lastIndexOf('(');
				assert paren_arg != -1;
				assert paren_reg != -1;
				var func_spc = lastIndexOfSpaceOrTab(line, paren_arg);
				assert func_spc != -1;
				var func = new FdFunction(libname, line.substring(func_spc + 1, paren_arg), line.substring(0, func_spc), offset, false);

				var p_arg = paren_arg + 1;
				var p_reg = paren_reg + 1;
				for(;;) {
					String reg = null;
					String name;
					String type;

					var next_reg = StringUtils.indexOfAny(line.substring(p_reg), ",)");
					if(next_reg != -1) {
						// may run out of registers with va_list (...)
						reg = line.substring(p_reg, next_reg + p_reg);
						p_reg = next_reg + p_reg + 1;
					}
	
					var next = StringUtils.indexOfAny(line.substring(p_arg), "(),") + p_arg;
					assert next >= p_arg && next < paren_reg;
					if(line.charAt(next) == ',' || line.charAt(next) == ')') {
						var arg_spc = lastIndexOfSpaceOrTab(line,next);
						assert arg_spc != -1;
						if(arg_spc > p_arg) {
							type = line.substring(p_arg, arg_spc);
							name = line.substring(arg_spc + 1, next);
							func.addArg(name, type, reg);
						}
	
						if(line.charAt(next) == ')') // end of args
							break;
	
						p_arg = next + 1; // next arg
					} else if(line.charAt(next) == '(') {
						// function pointer
						assert line.charAt(next + 1) == '*';
						var funcptr_paren = line.indexOf(')', next + 2);
						assert funcptr_paren != -1;
	
						var func_end = line.indexOf(')', funcptr_paren + 1);
						assert func_end != -1;
	
						name = line.substring(next + 2, funcptr_paren);
						type = line.substring(p_arg, next + 2) + line.substring(funcptr_paren, func_end + 1);
						func.addArg(name, type, reg);
	
						if(line.charAt(func_end + 1) == ')') // end of args
							break;
	
						assert line.charAt(func_end + 1) == ',';
						p_arg = func_end + 2;
					}
					if(line.charAt(p_arg) == ' ' || line.charAt(p_arg) == '\t') p_arg++;
				}
				//System.out.format("%s returns '%s' = -$%x\n", func.getName(false), func.getReturnType(), Math.abs(func.getBias()));
				//for(var arg : func.getArgs())
				//	System.out.format("\t'%s' '%s' (%s)\n", arg.name, arg.type, arg.reg);
				// varargs stubs share the same vector offset as the preceding "A"
				// function and aliases share the offset of the function they alias,
				// so neither should be registered as a distinct library vector entry.
				if(!isAlias && !isVarargs)
					funcTable.addFunction(func);
				isVarargs = false;
				isAlias = false;
				offset -= 6;
			}
		}

		if (funcTable != null && origLibName != null && origLibName.endsWith(".device")) {
			addDeviceVectors(funcTable);
		}
		return funcTable;
	}

	/**
	 * Every device has BeginIO() and AbortIO() at -30 and -36 (after the library vectors
	 * Open, Close, Expunge, Reserved); device SFD files only list the functions after them.
	 */
	private static void addDeviceVectors(FdLibFunctions funcTable) throws Exception {
		String lib = funcTable.getBaseName();
		if (funcTable.getFunctionByBias(-30) == null) {
			FdFunction beginIO = new FdFunction(lib, "BeginIO", "VOID", -30, false);
			beginIO.addArg("ioRequest", "struct IORequest *", "a1");
			funcTable.addFunction(beginIO);
		}
		if (funcTable.getFunctionByBias(-36) == null) {
			FdFunction abortIO = new FdFunction(lib, "AbortIO", "LONG", -36, false);
			abortIO.addArg("ioRequest", "struct IORequest *", "a1");
			funcTable.addFunction(abortIO);
		}
	}
}
