package fd;

import java.io.File;
import java.io.IOException;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;

import ghidra.framework.Application;

public class FdFunctionsInLibs {
	private List<FdFunction> funcsList;
	private List<String> libsList;
	private List<Entry<String, FdLibFunctions>> libFuncs;
	
	/** where each library's table came from, by key */
	private final Map<String, File> sources = new LinkedHashMap<>();

	private void initList(List<File> extra) {
		funcsList = new ArrayList<>();
		libsList = new ArrayList<>();
		libFuncs = new ArrayList<>();

		// bundled SFD files first; bundled FD files only add libraries no SFD describes
		Map<String, FdLibFunctions> tables = new LinkedHashMap<>();
		for (String sub : new String[] { "sfd", "fd" }) {
			try {
				File dir = Application.getModuleDataSubDirectory(sub).getFile(false);
				for (File f : sortedFiles(dir)) {
					add(tables, f, false);
				}
			} catch (IOException | RuntimeException e) {
				// no bundled files of this kind (or no Ghidra application, as in unit tests)
			}
		}
		// files given by the user replace bundled ones for the same library
		for (File f : extra) {
			if (f.isDirectory()) {
				for (File entry : sortedFiles(f)) {
					add(tables, entry, true);
				}
			} else if (f.isFile()) {
				add(tables, f, true);
			}
		}
		for (var e : tables.entrySet()) {
			libsList.add(e.getKey());
			libFuncs.add(new AbstractMap.SimpleEntry<String, FdLibFunctions>(e.getKey(), e.getValue()));
			funcsList.addAll(Arrays.asList(e.getValue().getFunctions()));
		}
	}

	private static List<File> sortedFiles(File dir) {
		File[] files = dir.listFiles(f -> {
			String n = f.getName().toLowerCase();
			return f.isFile() && (n.endsWith(".fd") || n.endsWith(".sfd"));
		});
		if (files == null) {
			return List.of();
		}
		// SFD before FD, so an SFD wins over an FD of the same library in one directory
		Arrays.sort(files, Comparator.comparing((File f) -> !f.getName().toLowerCase().endsWith(".sfd"))
				.thenComparing(File::getName));
		return Arrays.asList(files);
	}

	private void add(Map<String, FdLibFunctions> tables, File f, boolean replace) {
		FdLibFunctions fd = FdParser.readFile(f);
		if (fd == null || fd.getFunctions().length == 0) {
			return;
		}
		if (!f.getName().toLowerCase().endsWith(".sfd") && fd.getBaseVarName() != null && !tables.containsKey(fd.getBaseName())) {
			// an FD file does not name its library: if a known library has the same base
			// variable, it describes that one (cardres_lib.fd is card.resource)
			for (FdLibFunctions known : tables.values()) {
				if (fd.getBaseVarName().equals(known.getBaseVarName()) && known.getLibName() != null) {
					FdLibFunctions renamed = FdParser.readFile(f, known.getLibName());
					if (renamed != null) {
						fd = renamed;
					}
					break;
				}
			}
		}
		String key = fd.getBaseName().toLowerCase();
		File previous = sources.get(key);
		boolean sameDir = previous != null && previous.getParentFile() != null &&
			previous.getParentFile().equals(f.getParentFile());
		if (tables.containsKey(key) && (!replace || sameDir)) {
			return;
		}
		tables.put(key, fd);
		sources.put(key, f);
	}

	/** Only the bundled FD/SFD files. */
	public FdFunctionsInLibs() {
		this(List.of());
	}

	/**
	 * The bundled FD/SFD files plus these files and directories. A library described by
	 * one of these replaces the bundled description of the same library.
	 */
	public FdFunctionsInLibs(List<File> extra) {
		initList(extra);
	}

	/**
	 * @param path files and directories separated by ';' (or the platform path separator)
	 * @return the existing ones
	 */
	public static List<File> parsePath(String path) {
		List<File> files = new ArrayList<>();
		if (path == null) {
			return files;
		}
		for (String p : path.split("[;" + java.util.regex.Pattern.quote(File.pathSeparator) + "]")) {
			p = p.trim();
			if (p.startsWith("~" + File.separator) || p.equals("~")) {
				p = System.getProperty("user.home") + p.substring(1);
			}
			if (!p.isEmpty()) {
				files.add(new File(p));
			}
		}
		return files;
	}

	/** @return the file a library's table was read from, or null */
	public File getSource(String lib) {
		return sources.get(lib);
	}
	
	public String[] getLibsList(List<String> filter) {
		if (filter == null || filter.size() == 0) {
			return libsList.toArray(String[]::new);
		} else {
			return libsList.stream().filter(e -> filter.contains(e.toLowerCase())).toArray(String[]::new);
		}
	}
	
	public int findLibIndex(String lib) {
		return libsList.indexOf(lib);
	}
	
	public FdFunction[] getLibsFunctionsByBias(List<String> filter, int bias) {
		if (filter == null || filter.size() == 0) {
			return funcsList.stream().filter(e -> e.getBias() == bias).toArray(FdFunction[]::new);
		} else {
			return funcsList.stream().filter(e -> (filter.contains(e.getLib().toLowerCase()) && e.getBias() == bias)).toArray(FdFunction[]::new);
		}
	}
	
	public FdFunction[] getFunctionsByLibs(List<String> filter) {
		if (filter == null || filter.size() == 0) {
			return funcsList.toArray(FdFunction[]::new);
		} else {
			return funcsList.stream().filter(e -> filter.contains(e.getLib().toLowerCase())).toArray(FdFunction[]::new);
		}
	}
	
	public FdLibFunctions getFunctionTableByLib(String lib) {
		return libFuncs.stream().filter(e -> e.getKey().equals(lib)).map(e -> e.getValue()).findFirst().orElse(null);
	}

	/**
	 * Find a library by the name passed to OpenLibrary()/OpenResource(), e.g. "dos.library".
	 * The match ignores case and any leading path ("LIBS:dos.library").
	 * @param libName the library name
	 * @return the function table, or null if no SFD file describes this library
	 */
	public FdLibFunctions getFunctionTableByLibName(String libName) {
		if (libName == null) {
			return null;
		}
		String name = libName.substring(Math.max(libName.lastIndexOf(':'), libName.lastIndexOf('/')) + 1).toLowerCase();
		for (var e : libFuncs) {
			String n = e.getValue().getLibName();
			if (n != null && n.toLowerCase().equals(name)) {
				return e.getValue();
			}
		}
		return null;
	}

	/**
	 * @return the function tables of all known libraries
	 */
	public List<FdLibFunctions> getAllFunctionTables() {
		return libFuncs.stream().map(e -> e.getValue()).toList();
	}
}
