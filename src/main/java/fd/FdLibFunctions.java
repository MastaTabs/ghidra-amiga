package fd;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

public class FdLibFunctions {
	private List<FdFunction> funcs;
	private final String lib;
	private String libName;
	private String baseVarName;
	private String baseType;
	private HashMap<Integer, FdFunction> biasMap;
	private HashMap<String, FdFunction> nameMap;
	private List<FdFunction> indexTab;
	
	FdLibFunctions(String lib) {
		funcs = new ArrayList<FdFunction>();
		
		this.lib = lib;
		this.biasMap = new HashMap<Integer, FdFunction>();
		this.nameMap = new HashMap<String, FdFunction>();
		this.indexTab = new ArrayList<FdFunction>();
	}
	
	/**
	 * Create an empty function table, e.g. for a library whose vectors are known from its
	 * own binary rather than from an SFD file.
	 * @param lib library key, e.g. "foo_library"
	 * @param libName name for OpenLibrary(), e.g. "foo.library"
	 * @param baseVarName conventional base variable name, or null
	 * @param baseType C type of the base, e.g. "struct Library *", or null
	 */
	public static FdLibFunctions create(String lib, String libName, String baseVarName, String baseType) {
		FdLibFunctions f = new FdLibFunctions(lib);
		f.setLibName(libName);
		f.setBaseVarName(baseVarName);
		f.setBaseType(baseType);
		return f;
	}

	public final String getBaseName() {
		return lib;
	}

	/**
	 * @return the library name as used with OpenLibrary(), e.g. "dos.library", or null if unknown
	 */
	public final String getLibName() {
		return libName;
	}

	void setLibName(String libName) {
		this.libName = libName;
	}

	/**
	 * @return the conventional name of the variable holding the library base, without leading
	 *         underscores, e.g. "DOSBase", or null if unknown
	 */
	public final String getBaseVarName() {
		return baseVarName;
	}

	void setBaseVarName(String baseVarName) {
		this.baseVarName = baseVarName;
	}

	/**
	 * @return the C type of the library base, e.g. "struct DosLibrary *", or null if unknown
	 */
	public final String getBaseType() {
		return baseType;
	}

	void setBaseType(String baseType) {
		this.baseType = baseType;
	}
	
	public FdFunction getFunctionByIndex(int index) {
		return (index >= 0 && index < funcs.size()) ? funcs.get(index) : null;
	}
	
	public FdFunction[] getFunctions() {
		return funcs.toArray(FdFunction[]::new);
	}
	
	public Integer[] getBiases() {
		return biasMap.keySet().toArray(Integer[]::new);
	}
	
	public FdFunction getFunctionByBias(int bias) {
		return biasMap.getOrDefault(bias, null);
	}
	
	public String[] getFunctionNames() {
		return nameMap.keySet().toArray(String[]::new);
	}
	
	public boolean hasFunction(String name) {
		return nameMap.containsKey(name);
	}
	
	public FdFunction getFunctionByName(String name) {
		return nameMap.getOrDefault(name, null);
	}
	
	public void addFunction(FdFunction f) throws Exception {
		funcs.add(f);
		
		int bias = f.getBias();
		
		if (biasMap.containsKey(bias)) {
			throw new Exception(String.format("Bias %d already added!", bias));
		}
		
		biasMap.put(bias, f);
		
		String name = f.getName(false);
		nameMap.put(name, f);
		
		while (indexTab.size() < (Math.abs(bias) / 6)) {
			indexTab.add(null);
		}
		
		indexTab.set((Math.abs(bias) / 6) - 1, f);
	}
}
