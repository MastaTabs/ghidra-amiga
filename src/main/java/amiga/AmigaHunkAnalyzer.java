/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package amiga;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import fd.FdFunction;
import fd.FdFunctionsInLibs;
import fd.FdLibFunctions;
import fd.FdParser;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Resolves calls to Amiga shared libraries ({@code jsr -552(a6)}).
 *
 * Every library gets a synthetic memory block laid out like the real library: the jump
 * table below the base address, the library structure above it. Constant propagation
 * then tracks which library base each register holds:
 * <ul>
 * <li>{@code AbsExecBase} (address 4) holds exec.library's base;</li>
 * <li>{@code OpenLibrary()}/{@code OldOpenLibrary()}/{@code OpenResource()} return the base
 * of the library named by the string in A1;</li>
 * <li>a base stored to a global variable (absolute or A4-relative small data) is remembered,
 * so later loads from that variable yield the base again;</li>
 * <li>a function whose callers all pass the same base in A6 starts with that base in A6;</li>
 * <li>a program function that calls OpenLibrary() with a name from its caller is a wrapper:
 * at calls to it, a library name in A0/A1/D0/D1 or on top of the stack names the result;</li>
 * <li>small-data programs (A4 relative globals) get the A4 value seen in the startup code
 * at the entry of every function;</li>
 * <li>a variable whose stores are not visible (startup code, stubs) gets the library that
 * matches the offsets called through it and the argument registers set up for the calls.</li>
 * </ul>
 * Analysis repeats until no new facts turn up, because a base variable may be stored in a
 * function that is analyzed after the functions that use it. Calls whose base stays unknown
 * are guessed only when one library fits, and bookmarked under "Amiga Library Calls".
 */
public class AmigaHunkAnalyzer extends AbstractAnalyzer {
	static final String BOOKMARK_CATEGORY = "Amiga Library Calls";
	private static final String OPTION_AUTO_DETECT = "Auto-detect used libraries";
	private static final String OPTION_GUESS = "Guess library of unresolved A6 calls";
	private static final String OPTION_STORE_A4 = "Set small-data base register A4";
	static final String OPTION_FD_PATH = "Additional FD/SFD files";
	private static final int MAX_PASSES = 6;
	private static final long ABS_EXEC_BASE = 4;
	/** exec.library functions that return a library base for the name in A1 */
	private static final Set<String> OPEN_FUNCTIONS = Set.of("OpenLibrary", "OldOpenLibrary", "OpenResource");
	/** exec.library OpenDevice(devName A0, unit D0, ioRequest A1, flags D1) */
	private static final String OPEN_DEVICE = "OpenDevice";
	/** offsetof(struct IORequest, io_Device) */
	private static final int IO_DEVICE = 20;
	/** minimum size of the positive (base structure) part of a library block: sizeof(struct Library) */
	private static final int LIBRARY_STRUCT_SIZE = 34;

	private final List<String> filter = new ArrayList<String>();
	private FdFunctionsInLibs funcsList;
	private boolean autoDetect = true;
	private boolean guessUnresolved = true;
	private boolean storeSmallDataBase = true;
	/** extra FD/SFD files and directories, ';'-separated */
	private String fdPath = "";

	public AmigaHunkAnalyzer() {
		super("Amiga Library Calls", "Tracks library bases (A6) and resolves calls to Amiga system libraries", AnalyzerType.INSTRUCTION_ANALYZER);
		setSupportsOneTimeAnalysis();

		filter.add(FdParser.EXEC_LIB);
		filter.add(FdParser.DOS_LIB);
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		return program.getExecutableFormat().contains("Amiga") && !program.getExecutableFormat().contains("Kickstart");
	}

	@Override
	public boolean canAnalyze(Program program) {
		if(program.getLanguage().getProcessor().toString().equals("68000")) {
			loadFunctionTables();
			return true;
		}
		funcsList = null;
		return false;
	}

	/** (Re)read the bundled and the additional FD/SFD files, so changed files take effect. */
	private void loadFunctionTables() {
		funcsList = new FdFunctionsInLibs(FdFunctionsInLibs.parsePath(fdPath));
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPTION_FD_PATH, fdPath, null,
			"FD or SFD files, or directories of them, separated by ';'. They are read on every run, " +
				"so new or corrected files take effect when the analyzer runs again (Analysis > One Shot). " +
				"A file here replaces the bundled description of the same library. An FD file names its library " +
				"after the file (foo_lib.fd is foo.library) unless a comment '* ==libname foo.device' says otherwise.");
		String path = options.getString(OPTION_FD_PATH, fdPath);
		if (funcsList == null || !path.equals(fdPath)) {
			fdPath = path;
			loadFunctionTables();
		}
		options.registerOption(OPTION_AUTO_DETECT, autoDetect, null,
			"Also analyze libraries the program refers to by name, whose base variable has a symbol, " +
				"or which are inferred from the calls made through a variable");
		options.registerOption(OPTION_GUESS, guessUnresolved, null,
			"When A6 is not known at a call, use the only analyzed library that has a function at the offset, " +
				"or whose function's argument registers are the only ones set up before the call");

		options.registerOption(OPTION_STORE_A4, storeSmallDataBase, null,
			"For small-data programs, set the register value of A4 in functions that use it, " +
				"so the decompiler shows A4-relative globals by name");

		if (funcsList == null) {
			return;
		}

		String[] libsList = funcsList.getLibsList(null);
		for (String lib : libsList) {
			boolean defaultValue = filter.contains(lib);
			options.registerOption(lib, defaultValue, null, String.format("Analyze calls from %s", lib));
		}
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		super.optionsChanged(options, program);

		autoDetect = options.getBoolean(OPTION_AUTO_DETECT, autoDetect);
		guessUnresolved = options.getBoolean(OPTION_GUESS, guessUnresolved);
		storeSmallDataBase = options.getBoolean(OPTION_STORE_A4, storeSmallDataBase);
		String path = options.getString(OPTION_FD_PATH, fdPath);
		if (!path.equals(fdPath)) {
			fdPath = path;
			loadFunctionTables();
		}

		if (funcsList == null) {
			return;
		}

		filter.clear();

		String[] libsList = funcsList.getLibsList(null);
		for (String lib : libsList) {
			if (options.getBoolean(lib, false)) {
				filter.add(lib);
			}
		}
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) throws CancelledException {
		monitor.setMessage("Creating library functions...");
		loadFunctionTables(); // pick up FD/SFD files added or changed since the last run

		FlatProgramAPI fpa = new FlatProgramAPI(program);
		Map<String, AmigaLibrary> libs;
		FileDataTypeManager fdm = null;
		try {
			fdm = fpa.openDataTypeArchive(Application.getModuleDataFile("amiga_ndk39.gdt").getFile(false), true);

			// a library or device binary: its own functions run with A6 = its base
			libs = new LinkedHashMap<>();
			List<ResidentLibrary> residents = findResidentLibraries(program, monitor);
			for (ResidentLibrary res : residents) {
				if (res.autoInit()) {
					AmigaLibrary own = createOwnLibrary(fpa, fdm, res, log);
					if (own != null) {
						libs.put(own.getKey(), own);
					}
				} else if (program.getFunctionManager().getFunctionAt(res.rtInit()) == null) {
					AmigaUtils.setFunction(fpa, res.rtInit(), String.format("rt_Init_%s", res.key()), log);
				}
			}

			Set<String> wanted = new LinkedHashSet<>();
			wanted.add(FdParser.EXEC_LIB); // needed to follow AbsExecBase and OpenLibrary()
			wanted.addAll(filter);
			if (autoDetect) {
				wanted.addAll(detectUsedLibraries(program, monitor));
			}
			wanted.removeAll(libs.keySet());
			libs.putAll(createLibraries(fpa, fdm, wanted, log));
			if (libs.isEmpty()) {
				return true;
			}
			final FileDataTypeManager archive = fdm;
			analyzeCalls(program, set, libs, residents, fd -> {
				if (!autoDetect) {
					return null; // only the libraries selected in the options
				}
				try {
					return createLibrary(fpa, archive, fd, log);
				} catch (Exception e) {
					log.appendException(e);
					return null;
				}
			}, res -> {
				try {
					return createOwnLibrary(fpa, archive, res, log);
				} catch (Exception e) {
					log.appendException(e);
					return null;
				}
			}, monitor, log);
			return true;
		} catch (CancelledException e) {
			throw e;
		} catch (Exception e) {
			Msg.error(this, getName() + " failed: " + e.getMessage(), e);
			log.appendException(e);
			return false;
		} finally {
			if (fdm != null) {
				fdm.close();
			}
		}
	}

	private void analyzeCalls(Program program, AddressSetView set, Map<String, AmigaLibrary> libs,
			List<ResidentLibrary> residents, java.util.function.Function<FdLibFunctions, AmigaLibrary> libraryFactory,
			java.util.function.Function<ResidentLibrary, AmigaLibrary> ownLibraryFactory,
			TaskMonitor monitor, MessageLog log) throws CancelledException {
		BookmarkManager bm = program.getBookmarkManager();
		bm.removeBookmarks(set, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY, monitor);
		bm.removeBookmarks(set, BookmarkType.WARNING, BOOKMARK_CATEGORY, monitor);

		Knowledge k = new Knowledge(program, libs, libraryFactory);
		k.seed(funcsList);
		k.seedFields(funcsList);
		k.ownLibraryFactory = ownLibraryFactory;
		for (ResidentLibrary res : residents) {
			if (!res.autoInit()) {
				// InitResident() calls rt_Init with A6 = SysBase; it builds the library with MakeLibrary()
				k.manualResidents.add(res);
				if (k.exec != null) {
					k.fixedEntryA6.put(res.rtInit(), k.exec);
				}
				continue;
			}
			AmigaLibrary own = libs.get(res.key());
			if (own != null) {
				k.addOwnEntries(res, own);
			}
		}
		k.entryA6.putAll(k.fixedEntryA6);

		List<Function> functions = new ArrayList<>();
		FunctionIterator fiter = program.getFunctionManager().getFunctions(set, true);
		while (fiter.hasNext()) {
			Function func = fiter.next();
			if (!k.isLibraryAddress(func.getEntryPoint())) {
				functions.add(func);
			}
		}

		AddressSet orphanCode = findCodeOutsideFunctions(program, set, k, monitor);

		int pass;
		for (pass = 1; pass <= MAX_PASSES; pass++) {
			monitor.setMessage(String.format("Analysing library calls (pass %d)...", pass));
			monitor.initialize(functions.size() + orphanCode.getNumAddresses());
			k.startPass();
			// functions the system calls (library vectors, init code) may have been created during this run
			for (Address entry : k.fixedEntryA6.keySet()) {
				Function func = program.getFunctionManager().getFunctionAt(entry);
				if (func != null && !functions.contains(func)) {
					functions.add(func);
				}
			}
			for (Function func : functions) {
				monitor.checkCancelled();
				monitor.incrementProgress(1);
				analyzeFlow(program, func.getEntryPoint(), func.getBody(), k, monitor);
			}
			analyzeCodeOutsideFunctions(program, orphanCode, k, monitor);
			boolean entriesChanged = k.updateEntryAssumptions();
			boolean a4Changed = k.updateSmallDataBase();
			boolean inferred = k.inferBaseVariables(funcsList);
			boolean madeOwn = k.createRequestedOwnLibraries(log);
			if (!k.changed && !entriesChanged && !a4Changed && !inferred && !madeOwn) {
				break;
			}
		}

		resolveUnknownCalls(program, k, log);
		for (var e : k.missingFunctions.entrySet()) {
			if (!k.resolvedSites.contains(e.getKey())) {
				program.getBookmarkManager().setBookmark(e.getKey(), BookmarkType.WARNING, BOOKMARK_CATEGORY,
					"No function at " + e.getValue() + " in the library's FD/SFD file");
			}
		}
		k.markupBaseVariables(log);
		k.markupBaseFields(log);
		k.describeOwnBaseStructures(log);
		int a4Functions = storeSmallDataBase ? k.storeSmallDataBase(log) : 0;

		String summary = String.format("%s: %d library calls resolved, %d guessed, %d ambiguous; %d library bases opened, " +
				"%d devices opened, %d base variables (%d inferred from use), %d functions with known A6 on entry, small-data base %s (set in %d functions) (%d passes)",
			getName(), k.resolvedSites.size(), k.guessed, k.ambiguous, k.openedBases.size(),
			k.openedDevices.size(), k.baseVars.size() + k.smallDataVars.size() + k.fieldVars.size(), k.inferredVars, k.entryA6.size(),
			k.a4Base != null ? String.format("A4=0x%08x", k.a4Base) : "unknown", a4Functions, Math.min(pass, MAX_PASSES));
		log.appendMsg(summary);
		Msg.info(this, summary);
		if (!k.missingLibs.isEmpty()) {
			log.appendMsg(String.format("%s: no library description (SFD) for: %s", getName(), String.join(", ", k.missingLibs)));
		}
	}

	/**
	 * Propagate constants from {@code start}, staying within {@code body}.
	 * @return the addresses visited
	 */
	private AddressSetView analyzeFlow(Program program, Address start, AddressSetView body, Knowledge k,
			TaskMonitor monitor) throws CancelledException {
		SymbolicPropogator symEval = new SymbolicPropogator(program);
		symEval.setParamRefCheck(true);
		symEval.setReturnRefCheck(true);
		symEval.setStoredRefCheck(true);

		LibraryCallEvaluator eval = new LibraryCallEvaluator(program, start, k, monitor);
		return symEval.flowConstants(start, body, eval, true, monitor);
	}

	/** @return the instructions in {@code set} that belong to no function (and no library block) */
	private static AddressSet findCodeOutsideFunctions(Program program, AddressSetView set, Knowledge k,
			TaskMonitor monitor) throws CancelledException {
		AddressSet code = new AddressSet();
		var fm = program.getFunctionManager();
		InstructionIterator it = program.getListing().getInstructions(set, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			Address addr = instr.getMinAddress();
			if (fm.getFunctionContaining(addr) == null && !k.isLibraryAddress(addr)) {
				code.add(addr, instr.getMaxAddress());
			}
		}
		return code;
	}

	/**
	 * Code outside functions (e.g. reached only through jump tables or not recognized as a
	 * function): flow from the lowest address not yet visited until all of it is covered.
	 * Values flow along branches inside this code, but not in from functions.
	 */
	private void analyzeCodeOutsideFunctions(Program program, AddressSet code, Knowledge k, TaskMonitor monitor)
			throws CancelledException {
		AddressSet remaining = new AddressSet(code);
		while (!remaining.isEmpty()) {
			monitor.checkCancelled();
			Address start = remaining.getMinAddress();
			Instruction instr = program.getListing().getInstructionAt(start);
			if (instr == null) {
				instr = program.getListing().getInstructionContaining(start);
				remaining.delete(start, instr != null ? instr.getMaxAddress() : start);
				continue;
			}
			long before = remaining.getNumAddresses();
			AddressSetView visited = analyzeFlow(program, start, code, k, monitor);
			if (visited != null) {
				remaining.delete(visited);
			}
			remaining.delete(start, instr.getMaxAddress()); // always make progress
			monitor.incrementProgress(before - remaining.getNumAddresses());
		}
	}

	/**
	 * Calls whose base register was unknown in the final pass: use the single library that
	 * has a function at that offset, or flag the call for review.
	 */
	private void resolveUnknownCalls(Program program, Knowledge k, MessageLog log) {
		BookmarkManager bm = program.getBookmarkManager();
		for (var e : k.unresolved.entrySet()) {
			Address site = e.getKey();
			if (k.resolvedSites.contains(site)) {
				continue; // known on another path
			}
			Instruction instr = program.getListing().getInstructionAt(site);
			if (instr == null || hasLibraryCallReference(instr)) {
				continue; // resolved by an earlier run that knew more
			}
			int bias = e.getValue().bias();
			Set<String> argRegs = e.getValue().argRegs();
			List<AmigaLibrary> candidates = k.libs.values().stream().filter(l -> l.getFunction(bias) != null).toList();
			if (candidates.isEmpty()) {
				continue;
			}
			String names = candidates.stream()
					.map(l -> l.getDisplayName() + " " + l.getFunction(bias).getName(false))
					.collect(Collectors.joining(", "));
			AmigaLibrary guess = candidates.size() == 1 ? candidates.get(0) : null;
			if (guess == null) {
				// several libraries have this offset: take the only one whose argument registers are all set up
				List<AmigaLibrary> matching = candidates.stream()
						.filter(l -> argumentScore(l.getFunction(bias), argRegs) == 1.0 && !l.getFunction(bias).getArgs().isEmpty())
						.toList();
				boolean othersUnlikely = candidates.stream()
						.allMatch(l -> matching.contains(l) || argumentScore(l.getFunction(bias), argRegs) <= 0.5);
				if (matching.size() == 1 && othersUnlikely) {
					guess = matching.get(0);
				}
			}
			if (guess != null && guessUnresolved) {
				AmigaLibrary lib = guess;
				names = lib.getDisplayName() + " " + lib.getFunction(bias).getName(false);
				if (k.setCallReference(instr, lib.getFunctionAddress(bias))) {
					k.guessed++;
					bm.setBookmark(site, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY,
						String.format("A6 unknown, assumed %s", names));
				}
			} else if (guess == null && candidates.size() > 1) {
				k.ambiguous++;
				bm.setBookmark(site, BookmarkType.WARNING, BOOKMARK_CATEGORY,
					String.format("A6 unknown, library call %d(A6) could be: %s", bias, names));
			}
		}
	}

	/** @return true if the instruction already has a library call reference made by analysis */
	private static boolean hasLibraryCallReference(Instruction instr) {
		for (Reference r : instr.getReferencesFrom()) {
			if (r.isPrimary() && r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @return the fraction of the function's argument registers that were set up before the
	 *         call, 0.5 for a function without arguments
	 */
	static double argumentScore(FdFunction func, Set<String> argRegs) {
		if (func.getArgs().isEmpty()) {
			return 0.5;
		}
		long set = func.getArgs().stream().filter(a -> a.reg != null && argRegs.contains(a.reg.toUpperCase())).count();
		return (double) set / func.getArgs().size();
	}

	/**
	 * A library or device in the program, from its RomTag: with auto-init, the vectors and
	 * init function come from the init table; otherwise {@code rtInit} is code that builds
	 * the library with MakeLibrary() and the vectors are empty until that call is seen.
	 */
	record ResidentLibrary(String key, String name, boolean device, long dataSize, List<Address> vectors,
			Address initFunc, Address rtInit) {
		boolean autoInit() {
			return !vectors.isEmpty();
		}
	}

	/** A MakeLibrary() call with a constant vector table, waiting to become the own library. */
	record MakeLibraryCall(Address vectorTable, long dataSize, Address initFunc) {
	}

	private static final int NT_DEVICE = 3;
	private static final int NT_LIBRARY = 9;
	private static final int RTF_AUTOINIT = 0x80;
	/** base structure type and its placeholder field created by {@link AmigaUtils#analyzeResident} */
	private static final String OWN_BASE_STRUCT = "BaseLib";
	private static final String OWN_BASE_PLACEHOLDER = "field0";

	/** @return the auto-init libraries and devices whose RomTag is in the program */
	private List<ResidentLibrary> findResidentLibraries(Program program, TaskMonitor monitor) throws CancelledException {
		List<ResidentLibrary> result = new ArrayList<>();
		Memory mem = program.getMemory();
		byte[] matchWord = { 0x4a, (byte) 0xfc };
		for (AddressRange range : mem.getLoadedAndInitializedAddressSet()) {
			Address from = range.getMinAddress();
			while (from != null && from.compareTo(range.getMaxAddress()) < 0) {
				monitor.checkCancelled();
				Address hit = mem.findBytes(from, range.getMaxAddress(), matchWord, null, true, monitor);
				if (hit == null) {
					break;
				}
				try {
					ResidentLibrary res = parseResident(program, hit);
					if (res != null) {
						result.add(res);
					}
				} catch (MemoryAccessException | AddressOutOfBoundsException e) {
					// not a RomTag
				}
				from = hit.add(2);
			}
		}
		return result;
	}

	private ResidentLibrary parseResident(Program program, Address tag) throws MemoryAccessException {
		Memory mem = program.getMemory();
		AddressSpace space = tag.getAddressSpace();
		if ((mem.getInt(tag.add(2)) & 0xffffffffL) != tag.getOffset()) {
			return null; // rt_MatchTag must point to itself
		}
		int flags = mem.getByte(tag.add(10)) & 0xff;
		int type = mem.getByte(tag.add(12)) & 0xff;
		if (type != NT_LIBRARY && type != NT_DEVICE) {
			return null;
		}
		String name = readCString(program, space.getAddress(mem.getInt(tag.add(14)) & 0xffffffffL));
		Address rtInit = space.getAddress(mem.getInt(tag.add(22)) & 0xffffffffL);
		if (name == null || name.isEmpty() || !mem.contains(rtInit)) {
			return null;
		}
		FdLibFunctions sfd = funcsList.getFunctionTableByLibName(name);
		String key = sfd != null ? sfd.getBaseName() : name.replace('.', '_');
		if ((flags & RTF_AUTOINIT) == 0) {
			return new ResidentLibrary(key, name, type == NT_DEVICE, 0, List.of(), null, rtInit);
		}
		Address initTable = rtInit;
		long dataSize = mem.getInt(initTable) & 0xffffffffL;
		Address funcTable = space.getAddress(mem.getInt(initTable.add(4)) & 0xffffffffL);
		long initFunc = mem.getInt(initTable.add(12)) & 0xffffffffL;

		List<Address> vectors = parseVectorTable(program, funcTable);
		if (vectors.size() < 4) {
			return null;
		}
		Address init = initFunc != 0 && mem.contains(space.getAddress(initFunc)) ? space.getAddress(initFunc) : null;
		return new ResidentLibrary(key, name, type == NT_DEVICE, dataSize, vectors, init, null);
	}

	/**
	 * @return the function addresses of a library vector table: absolute pointers ended by
	 *         -1, or -1 followed by word offsets from the table start ended by -1
	 */
	static List<Address> parseVectorTable(Program program, Address funcTable) throws MemoryAccessException {
		Memory mem = program.getMemory();
		AddressSpace space = funcTable.getAddressSpace();
		List<Address> vectors = new ArrayList<>();
		if (mem.getShort(funcTable) == -1) {
			// relative: -1, then word offsets from the table start, terminated by -1
			for (int i = 1; i < 2000; i++) {
				short rel = mem.getShort(funcTable.add(2L * i));
				if (rel == -1) {
					break;
				}
				vectors.add(funcTable.add(rel));
			}
		} else {
			for (int i = 0; i < 1000; i++) {
				int abs = mem.getInt(funcTable.add(4L * i));
				Address vector = space.getAddress(abs & 0xffffffffL);
				if (abs == -1 || !mem.contains(vector)) {
					break;
				}
				vectors.add(vector);
			}
		}
		return vectors;
	}

	/**
	 * The library implemented by this program: its vectors, named from its SFD file where one
	 * exists, otherwise after the implementing functions.
	 */
	private AmigaLibrary createOwnLibrary(FlatProgramAPI fpa, FileDataTypeManager fdm, ResidentLibrary res, MessageLog log)
			throws Exception {
		Program program = fpa.getCurrentProgram();
		FdLibFunctions sfd = funcsList.getFunctionTableByLibName(res.name());
		FdLibFunctions own = FdLibFunctions.create(res.key(), res.name(), sfd != null ? sfd.getBaseVarName() : null,
			sfd != null ? sfd.getBaseType() : (res.device() ? "struct Device *" : "struct Library *"));
		String[] standard = res.device()
				? new String[] { "Open", "Close", "Expunge", "Reserved", "BeginIO", "AbortIO" }
				: new String[] { "Open", "Close", "Expunge", "Reserved" };
		var fm = program.getFunctionManager();
		for (int i = 0; i < res.vectors().size(); i++) {
			int bias = -6 * (i + 1);
			FdFunction f = sfd != null ? sfd.getFunctionByBias(bias) : null;
			if (f == null) {
				Function impl = fm.getFunctionAt(res.vectors().get(i));
				String name = i < standard.length ? standard[i]
						: impl != null && impl.getSymbol().getSource() != SourceType.DEFAULT ? impl.getName()
						: String.format("LibFunc_%03d", i - standard.length);
				f = new FdFunction(res.key(), name, "ULONG", bias, false);
			}
			own.addFunction(f);
		}
		AmigaLibrary lib = createLibrary(fpa, fdm, own, res.dataSize(), log);
		if (lib == null) {
			return null;
		}
		for (int i = 0; i < res.vectors().size(); i++) {
			Address vector = res.vectors().get(i);
			if (fm.getFunctionAt(vector) == null) {
				clearDataForCode(program, vector);
				AmigaUtils.setFunction(fpa, vector, own.getFunctionByBias(-6 * (i + 1)).getName(false), log);
			}
			lib.setImplementation(-6 * (i + 1), vector);
		}
		lib.setInitFunction(res.initFunc());
		if (res.initFunc() != null && fm.getFunctionAt(res.initFunc()) == null) {
			clearDataForCode(program, res.initFunc());
			AmigaUtils.setFunction(fpa, res.initFunc(), String.format("LibInit_%s", res.key()), log);
		}
		return lib;
	}

	/**
	 * Remove data the auto-analysis guessed (typically a string) where we know code starts,
	 * so the function can be disassembled.
	 */
	private static void clearDataForCode(Program program, Address addr) {
		Data data = program.getListing().getDefinedDataContaining(addr);
		if (data != null) {
			program.getListing().clearCodeUnits(data.getAddress(), data.getMaxAddress(), false);
		}
	}

	/** @return the printable C string at {@code addr} (at most 255 characters), or null */
	static String readCString(Program program, Address addr) {
		Memory mem = program.getMemory();
		StringBuilder sb = new StringBuilder();
		try {
			for (int i = 0; i < 256; i++) {
				byte b = mem.getByte(addr.add(i));
				if (b == 0) {
					return sb.toString();
				}
				if (b < 0x20 || b > 0x7e) {
					return null;
				}
				sb.append((char) b);
			}
		} catch (MemoryAccessException | RuntimeException e) {
			// not a readable string
		}
		return null;
	}

	/**
	 * Find libraries the program refers to: by a "xxx.library" string, or by a symbol named
	 * after the library base variable (e.g. _GfxBase).
	 */
	private Set<String> detectUsedLibraries(Program program, TaskMonitor monitor) throws CancelledException {
		Set<String> found = new LinkedHashSet<>();
		Memory mem = program.getMemory();
		AddressSetView initialized = mem.getLoadedAndInitializedAddressSet();
		SymbolTable st = program.getSymbolTable();

		for (FdLibFunctions fd : funcsList.getAllFunctionTables()) {
			monitor.checkCancelled();
			if (fd.getBaseVarName() != null && !findBaseVarSymbols(st, fd.getBaseVarName()).isEmpty()) {
				found.add(fd.getBaseName());
				continue;
			}
			if (fd.getLibName() == null) {
				continue;
			}
			byte[] pattern = (fd.getLibName() + "\0").getBytes(StandardCharsets.US_ASCII);
			for (AddressRange range : initialized) {
				if (mem.findBytes(range.getMinAddress(), range.getMaxAddress(), pattern, null, true, monitor) != null) {
					found.add(fd.getBaseName());
					break;
				}
			}
		}
		return found;
	}

	/** @return memory symbols named {@code name}, {@code _name} or {@code __name} */
	static List<Symbol> findBaseVarSymbols(SymbolTable st, String name) {
		List<Symbol> result = new ArrayList<>();
		for (String n : new String[] { name, "_" + name, "__" + name }) {
			for (Symbol s : st.getGlobalSymbols(n)) {
				if (s.getAddress().isMemoryAddress()) {
					result.add(s);
				}
			}
		}
		return result;
	}

	private Map<String, AmigaLibrary> createLibraries(FlatProgramAPI fpa, FileDataTypeManager fdm, Set<String> keys, MessageLog log) throws Exception {
		Map<String, AmigaLibrary> libs = new LinkedHashMap<>();
		for (String key : keys) {
			FdLibFunctions fd = funcsList.getFunctionTableByLib(key);
			if (fd == null || fd.getFunctions().length == 0) {
				continue;
			}
			AmigaLibrary lib = createLibrary(fpa, fdm, fd, log);
			if (lib != null) {
				libs.put(key, lib);
			}
		}
		return libs;
	}

	private static DataType getAmigaDataType(String type, FileDataTypeManager fdm) {
		if (type == null) {
			return null; // FD files have no types: the caller uses an undefined of the register's size
		}
		DataType dataType = PointerDataType.dataType;
		type = type.replace("struct ", "");
		type = type.replace("const ", "");
		type = type.replace("CONST ", "");
		type = type.replace("volatile ", "");
		type = type.replace("VOLATILE ", "");
		if(type.contains("("))
			return new PointerDataType(new FunctionDefinitionDataType("FUNC")); // TODO: correct function pointer type
		for(var word : type.split("\\s+")) {
			if(word.equals("*")) {
				dataType = new PointerDataType(dataType);
			} else if(word.equals("**")) {
				dataType = new PointerDataType(new PointerDataType(dataType));
			} else {
				var list = new ArrayList<DataType>();
				fdm.findDataTypes(word, list);
				dataType = !list.isEmpty() ? list.get(0) : null;
				if(dataType == null)
					System.out.println(word + " not found!");
			}
		}
		return dataType;
	}

	/** @return the library base structure (e.g. DosLibrary for "struct DosLibrary *"), resolved in the program */
	private static DataType getBaseStruct(Program program, FileDataTypeManager fdm, FdLibFunctions fd) {
		String name = "Library";
		if (fd.getBaseType() != null) {
			String t = fd.getBaseType().replace("struct", "").replace("*", "").trim();
			if (!t.isEmpty() && !t.contains(" ")) {
				name = t;
			}
		}
		DataType dt = AmigaUtils.getAmigaDataType(fdm, name);
		if (dt == null) {
			dt = AmigaUtils.getAmigaDataType(fdm, "Library");
		}
		return dt != null ? program.getDataTypeManager().resolve(dt, DataTypeConflictHandler.DEFAULT_HANDLER) : null;
	}

	/**
	 * Register storage for an argument or return value: "d0", "d0-d1" (64-bit value in a
	 * register pair, most significant first), and an 8-byte type in a single data register
	 * uses that register and the next one (IEEE double results in D0/D1).
	 */
	private static VariableStorage registerStorage(Program program, String regSpec, DataType dataType)
			throws InvalidInputException {
		String[] parts = regSpec.split("-");
		Register first = program.getRegister(parts[0].trim().toUpperCase());
		if (first == null) {
			throw new InvalidInputException("unknown register " + regSpec);
		}
		Register second = null;
		if (parts.length == 2) {
			second = program.getRegister(parts[1].trim().toUpperCase());
		} else if (dataType != null && dataType.getLength() == 8 && first.getName().matches("D[0-6]")) {
			second = program.getRegister("D" + (first.getName().charAt(1) - '0' + 1));
		}
		return second != null ? new VariableStorage(program, first, second) : new VariableStorage(program, first);
	}

	private static long alignUp(long value, long align) {
		return ((value + align - 1) / align) * align;
	}

	/** @return the lowest address at or above {@code start} where {@code size} bytes do not overlap any block */
	private static Address findFreeRange(Program program, long start, long size, long align) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		long addr = alignUp(start, align);
		boolean moved = true;
		while (moved) {
			moved = false;
			for (MemoryBlock b : program.getMemory().getBlocks()) {
				if (!b.getStart().getAddressSpace().equals(space)) {
					continue;
				}
				long bs = b.getStart().getOffset();
				long be = b.getEnd().getOffset();
				if (addr <= be && bs <= addr + size - 1) {
					addr = alignUp(be + 1, align);
					moved = true;
				}
			}
		}
		return space.getAddress(addr);
	}

	private AmigaLibrary createLibrary(FlatProgramAPI fpa, FileDataTypeManager fdm, FdLibFunctions fd, MessageLog log) throws Exception {
		return createLibrary(fpa, fdm, fd, 0, log);
	}

	/**
	 * @param minBaseSize minimum size of the base structure part (a library's own data size)
	 */
	private AmigaLibrary createLibrary(FlatProgramAPI fpa, FileDataTypeManager fdm, FdLibFunctions fd, long minBaseSize,
			MessageLog log) throws Exception {
		Program program = fpa.getCurrentProgram();
		String key = fd.getBaseName();
		DataType baseStruct = getBaseStruct(program, fdm, fd);

		MemoryBlock existing = program.getMemory().getBlock(key);
		if (existing != null) {
			String comment = existing.getComment();
			int at = comment != null && comment.startsWith(AmigaLibrary.BLOCK_COMMENT_PREFIX) ? comment.lastIndexOf("0x") : -1;
			if (at < 0) {
				log.appendMsg(String.format("%s: block %s uses the old layout without a library base; " +
					"delete the block and re-run the analyzer to track this library", getName(), key));
				return null;
			}
			Address base = existing.getStart().getNewAddress(Long.parseUnsignedLong(comment.substring(at + 2), 16));
			// the FD/SFD file may have changed since the block was made: update it
			existing = growBlockDown(program, existing, base, fd, log);
			defineFunctions(fpa, fdm, fd, existing, base, log);
			return new AmigaLibrary(fd, existing, base, baseStruct);
		}

		long negSize = jumpTableSize(fd);
		long posSize = alignUp(Math.max(Math.max(LIBRARY_STRUCT_SIZE, minBaseSize), baseStruct != null ? baseStruct.getLength() : 0), 4);

		Address segAddr = findFreeRange(program, AmigaHunkLoader.getImageBase(0), negSize + posSize, 0x1000);
		MemoryBlock block = AmigaUtils.createSegment(null, fpa, key, segAddr.getOffset(), negSize + posSize, true, true, log);
		if (block == null) {
			return null;
		}
		Address base = segAddr.add(negSize);
		block.setComment(String.format("%s%s, base at 0x%08x", AmigaLibrary.BLOCK_COMMENT_PREFIX,
			fd.getLibName() != null ? fd.getLibName() : key, base.getOffset()));

		fpa.createLabel(base, key, true, SourceType.ANALYSIS);
		if (baseStruct != null) {
			DataUtilities.createData(program, base, baseStruct, -1, false, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		}

		defineFunctions(fpa, fdm, fd, block, base, log);
		return new AmigaLibrary(fd, block, base, baseStruct);
	}

	/** @return the size of the jump table part needed for these functions */
	private static long jumpTableSize(FdLibFunctions fd) {
		long negSize = 6 * 5; // Library 5+, Device 7+
		for (FdFunction func : fd.getFunctions()) {
			negSize = Math.max(negSize, Math.abs(func.getBias()) + 6);
		}
		return alignUp(negSize, 4);
	}

	/**
	 * Make room below an existing library block when its description now has more
	 * functions than when the block was created.
	 * @return the block to use, the original one if it did not need to or could not grow
	 */
	private MemoryBlock growBlockDown(Program program, MemoryBlock block, Address base, FdLibFunctions fd, MessageLog log) {
		long have = base.subtract(block.getStart());
		long need = jumpTableSize(fd);
		if (need <= have) {
			return block;
		}
		Address start = base.subtract(need);
		Memory mem = program.getMemory();
		if (start.getOffset() < AmigaHunkLoader.getImageBase(0) ||
			mem.intersects(start, block.getStart().subtract(1))) {
			log.appendMsg(String.format("%s: block %s has no room for the new functions of %s below 0x%08x; " +
				"delete the block and re-run the analyzer", getName(), block.getName(), fd.getLibName(), block.getStart().getOffset()));
			return block;
		}
		try {
			String name = block.getName();
			String comment = block.getComment();
			long size = block.getStart().subtract(start);
			MemoryBlock ext = block.isInitialized()
					? mem.createInitializedBlock(name + "_ext", start, size, (byte) 0, TaskMonitor.DUMMY, false)
					: mem.createUninitializedBlock(name + "_ext", start, size, false);
			ext.setRead(block.isRead());
			ext.setWrite(block.isWrite());
			ext.setExecute(block.isExecute());
			try {
				MemoryBlock joined = mem.join(ext, block);
				joined.setName(name);
				joined.setComment(comment);
				return joined;
			} catch (Exception e) {
				mem.removeBlock(ext, TaskMonitor.DUMMY);
				throw e;
			}
		} catch (Exception e) {
			log.appendMsg(String.format("%s: could not grow block %s: %s", getName(), block.getName(), e.getMessage()));
			return block;
		}
	}

	/**
	 * Create, or update, the jump table functions of a library from its description.
	 * Names and signatures the user has set are kept.
	 */
	private void defineFunctions(FlatProgramAPI fpa, FileDataTypeManager fdm, FdLibFunctions fd, MemoryBlock block,
			Address base, MessageLog log) throws Exception {
		Program program = fpa.getCurrentProgram();
		var fm = program.getFunctionManager();
		for (FdFunction func : fd.getFunctions()) {
			Address funcAddress = base.add(func.getBias());
			if (!block.contains(funcAddress)) {
				continue;
			}
			String name = func.getName(true).replace(FdFunction.LIB_SPLITTER, "_");
			Function function = fm.getFunctionAt(funcAddress);
			if (function == null) {
				// e.g. undefined data an earlier run created for a call to an offset then unknown
				Data data = program.getListing().getDefinedDataContaining(funcAddress);
				if (data != null) {
					program.getListing().clearCodeUnits(data.getAddress(), data.getMaxAddress(), false);
				}
				AmigaUtils.setFunction(fpa, funcAddress, name, log);
				function = fm.getFunctionAt(funcAddress);
				if (function == null) {
					continue;
				}
			} else {
				if (function.getSymbol().getSource() != SourceType.USER_DEFINED && !function.getName().equals(name)) {
					function.setName(name, SourceType.ANALYSIS);
				}
				if (function.getSignatureSource() == SourceType.USER_DEFINED) {
					continue;
				}
			}
			function.setCustomVariableStorage(true);

			try {
				List<ParameterImpl> params = new ArrayList<>();
				for (var arg : func.getArgs()) {
					DataType dataType = getAmigaDataType(arg.type, fdm);
					VariableStorage storage = registerStorage(program, arg.reg, dataType);
					params.add(new ParameterImpl(arg.name, dataType != null ? dataType : Undefined.getUndefinedDataType(storage.size()),
						storage, program));
				}

				var retType = func.getReturnType();
				ReturnParameterImpl returnValue;
				if ("VOID".equals(retType)) {
					returnValue = new ReturnParameterImpl(VoidDataType.dataType, VariableStorage.VOID_STORAGE, program);
				} else {
					DataType dataType = getAmigaDataType(retType, fdm);
					VariableStorage storage = registerStorage(program, "d0", dataType);
					returnValue = new ReturnParameterImpl(dataType != null ? dataType : Undefined.getUndefinedDataType(storage.size()),
						storage, program);
				}
				function.updateFunction(null, returnValue, FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS, params.toArray(ParameterImpl[]::new));
			} catch (InvalidInputException | DuplicateNameException e) {
				log.appendMsg(String.format("%s: no signature for %s: %s", getName(), func.getName(true), e.getMessage()));
			}
			if (program.getListing().getDefinedDataAt(funcAddress) == null) {
				DataUtilities.createData(program, funcAddress, new ArrayDataType(ByteDataType.dataType, 6, -1), -1, false,
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			}
		}
	}

	/**
	 * Everything known about library bases in the program. Grows monotonically over the
	 * passes, except that a variable seen holding two different libraries is dropped.
	 */
	/** A library call through a register of unknown value, and the registers set up before it. */
	record CallEvidence(int bias, Set<String> argRegs) {
	}

	/**
	 * A field of a structure, e.g. {@code struct Global}'s UtilityBase: a base variable
	 * wherever a pointer to such a structure is, found by the types of the program.
	 * {@code struct} is the structure's data type path.
	 */
	record FieldKey(String struct, long offset) {
	}

	private static final class Knowledge {
		final Program program;
		final Map<String, AmigaLibrary> libs;
		final java.util.function.Function<FdLibFunctions, AmigaLibrary> libraryFactory;
		final Map<Long, AmigaLibrary> byBase = new HashMap<>();
		final AmigaLibrary exec;

		/** global variables holding a library base */
		final Map<Address, AmigaLibrary> baseVars = new LinkedHashMap<>();
		final Set<Address> conflictVars = new HashSet<>();
		/** small-data variables (A4 relative) holding a library base, by displacement */
		final Map<Long, AmigaLibrary> smallDataVars = new LinkedHashMap<>();
		final Set<Long> conflictSmallData = new HashSet<>();
		/** structure fields holding a library base */
		final Map<FieldKey, AmigaLibrary> fieldVars = new LinkedHashMap<>();
		final Set<FieldKey> conflictFields = new HashSet<>();
		/** fields whose name or type says which library they hold; created on first use */
		final Map<FieldKey, FdLibFunctions> fieldSeeds = new HashMap<>();
		/** calls through a known base to an offset its FD/SFD file does not describe */
		final Map<Address, String> missingFunctions = new LinkedHashMap<>();
		/** functions entered with a known library base in A6 */
		Map<Address, AmigaLibrary> entryA6 = new HashMap<>();
		/** A6 / D0 on entry known from how the system calls them (library vectors, auto-init) */
		final Map<Address, AmigaLibrary> fixedEntryA6 = new HashMap<>();
		final Map<Address, AmigaLibrary> fixedEntryD0 = new HashMap<>();
		/** residents without auto-init, and the MakeLibrary() calls that build them */
		final List<ResidentLibrary> manualResidents = new ArrayList<>();
		final Map<Address, MakeLibraryCall> makeLibraryCalls = new LinkedHashMap<>();
		final Map<Address, AmigaLibrary> ownByVectorTable = new HashMap<>();
		java.util.function.Function<ResidentLibrary, AmigaLibrary> ownLibraryFactory;
		/** small-data base register value (A4), if the program uses the small-data model */
		Long a4Base;
		/** variables (Address, or Long A4 displacement) holding a pointer to an IORequest of a device */
		final Map<Object, AmigaLibrary> ioRequestVars = new HashMap<>();
		final Set<Object> conflictIoRequestVars = new HashSet<>();
		/** io_Device fields of static IORequests: base variables, but not to be labelled */
		final Set<Address> ioDeviceFields = new HashSet<>();
		final Set<Address> openedDevices = new HashSet<>();
		/** program functions that open a library whose name they get from their caller */
		final Set<Address> openers = new HashSet<>();
		int inferredVars;

		// per pass
		boolean changed;
		/** callee entry -> (call site -> library in A6, or null if unknown) */
		final Map<Address, Map<Address, AmigaLibrary>> observedCalls = new HashMap<>();
		final Map<Address, CallEvidence> unresolved = new LinkedHashMap<>();
		/** A4 values seen at (d16,A4) accesses and at calls -> count */
		final Map<Long, Integer> a4Constants = new HashMap<>();
		/** functions accessing (d16,A4) without knowing A4 */
		final Set<Address> a4SymbolicUsers = new HashSet<>();
		/** flow start -> A4 values seen at (d16,A4) accesses (null: unknown) */
		final Map<Address, Set<Long>> a4ValuesByFunction = new HashMap<>();
		/** variable (Address, or Long A4 displacement) -> call site -> calls made through its value */
		final Map<Object, Map<Address, CallEvidence>> evidence = new HashMap<>();
		final Set<Address> resolvedSites = new HashSet<>();
		final Set<Address> openedBases = new HashSet<>();

		// statistics
		int guessed;
		int ambiguous;
		final Set<String> missingLibs = new LinkedHashSet<>();

		Knowledge(Program program, Map<String, AmigaLibrary> libs,
				java.util.function.Function<FdLibFunctions, AmigaLibrary> libraryFactory) {
			this.program = program;
			this.libs = libs;
			this.libraryFactory = libraryFactory;
			for (AmigaLibrary lib : libs.values()) {
				byBase.put(lib.getBase().getOffset(), lib);
			}
			exec = libs.get(FdParser.EXEC_LIB);
		}

		void seed(FdFunctionsInLibs funcsList) {
			if (exec != null) {
				baseVars.put(program.getAddressFactory().getDefaultAddressSpace().getAddress(ABS_EXEC_BASE), exec);
			}
			SymbolTable st = program.getSymbolTable();
			for (AmigaLibrary lib : libs.values()) {
				if (lib.getFunctions().getBaseVarName() == null) {
					continue;
				}
				for (Symbol s : findBaseVarSymbols(st, lib.getFunctions().getBaseVarName())) {
					if (!isLibraryAddress(s.getAddress()) || isOwnBaseField(s.getAddress())) {
						recordVar(s.getAddress(), lib);
					}
				}
			}
		}

		/**
		 * Fields named like a library's base variable (e.g. "UtilityBase") or typed as a
		 * pointer to a library's base structure (e.g. "struct DosLibrary *").
		 */
		void seedFields(FdFunctionsInLibs funcsList) {
			Map<String, FdLibFunctions> byVar = new HashMap<>();
			Map<String, FdLibFunctions> byStruct = new HashMap<>();
			for (FdLibFunctions fd : funcsList.getAllFunctionTables()) {
				if (fd.getBaseVarName() != null) {
					byVar.putIfAbsent(fd.getBaseVarName(), fd);
				}
				String type = fd.getBaseType();
				if (type != null) {
					String name = type.replace("struct", "").replace("*", "").trim();
					if (!name.equals("Library") && !name.isEmpty()) {
						byStruct.putIfAbsent(name, fd);
					}
				}
			}
			var it = program.getDataTypeManager().getAllStructures();
			while (it.hasNext()) {
				Structure struct = it.next();
				for (DataTypeComponent c : struct.getDefinedComponents()) {
					if (c.getLength() != 4) {
						continue;
					}
					FdLibFunctions fd = null;
					if (c.getFieldName() != null) {
						fd = byVar.get(c.getFieldName().replaceFirst("^_+", ""));
					}
					if (fd == null && pointee(c.getDataType()) instanceof Structure target) {
						fd = byStruct.get(target.getName());
					}
					if (fd != null) {
						fieldSeeds.put(new FieldKey(struct.getPathName(), c.getOffset()), fd);
					}
				}
			}
		}

		/** @return the library in this field, if known */
		AmigaLibrary fieldLibrary(FieldKey key) {
			AmigaLibrary lib = fieldVars.get(key);
			if (lib == null && !conflictFields.contains(key)) {
				FdLibFunctions fd = fieldSeeds.get(key);
				if (fd != null && (lib = ensureLibrary(fd)) != null) {
					recordField(key, lib);
				}
			}
			return lib;
		}

		void recordField(FieldKey key, AmigaLibrary lib) {
			changed |= record(fieldVars, conflictFields, key, lib);
		}

		void startPass() {
			changed = false;
			observedCalls.clear();
			unresolved.clear();
			resolvedSites.clear();
			missingFunctions.clear();
			openedBases.clear();
			openedDevices.clear();
			a4Constants.clear();
			a4SymbolicUsers.clear();
			a4ValuesByFunction.clear();
			evidence.clear();
		}

		Address toAddress(long offset) {
			return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset & 0xffffffffL);
		}

		/** @return the library for {@code fd}, creating its memory block if needed */
		AmigaLibrary ensureLibrary(FdLibFunctions fd) {
			AmigaLibrary lib = libs.get(fd.getBaseName());
			if (lib == null && (lib = libraryFactory.apply(fd)) != null) {
				libs.put(fd.getBaseName(), lib);
				byBase.put(lib.getBase().getOffset(), lib);
			}
			return lib;
		}

		/**
		 * The program uses the small-data model if several functions access (d16,A4)
		 * without setting A4, and every place where A4 is known agrees on its value.
		 * @return true if the base was learned in this pass
		 */
		boolean updateSmallDataBase() {
			if (a4Base != null || a4SymbolicUsers.size() < 2 || a4Constants.size() != 1) {
				return false;
			}
			long value = a4Constants.keySet().iterator().next();
			if (a4Constants.get(value) < 2) {
				return false;
			}
			// must point into the program's own data, not e.g. a library base kept in A4
			Address addr = toAddress(value);
			// SAS/C points A4 at data + 0x7ffe, which may lie beyond a small data hunk
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (block == null && value >= 0x7ffe) {
				block = program.getMemory().getBlock(toAddress(value - 0x7ffe));
			}
			if (block == null || isLibraryAddress(addr) || block.getStart().getOffset() == ABS_EXEC_BASE) {
				return false;
			}
			a4Base = value;
			for (var e : smallDataVars.entrySet()) {
				recordVar(toAddress(a4Base + e.getKey()), e.getValue());
			}
			for (var e : new ArrayList<>(ioRequestVars.entrySet())) {
				if (e.getKey() instanceof Long disp) {
					recordIoRequestVar(toAddress(a4Base + disp), e.getValue());
				}
			}
			return true;
		}

		/**
		 * Infer the library of variables whose value was never seen being stored (e.g. set
		 * through a stub function or by startup code): a library must have a function at
		 * every offset called through the variable, and its argument registers should have
		 * been set up before the calls.
		 * @return true if a variable was inferred
		 */
		boolean inferBaseVariables(FdFunctionsInLibs funcs) {
			boolean any = false;
			for (var e : evidence.entrySet()) {
				Object key = e.getKey();
				if (key instanceof Long disp && a4Base != null) {
					key = toAddress(a4Base + disp);
				}
				if (key instanceof Address a ? (baseVars.containsKey(a) || conflictVars.contains(a))
						: key instanceof FieldKey f ? (fieldVars.containsKey(f) || conflictFields.contains(f))
						: (smallDataVars.containsKey(key) || conflictSmallData.contains(key))) {
					continue;
				}
				var sites = e.getValue().values();
				FdLibFunctions best = null;
				double bestScore = -1, secondScore = -1;
				for (FdLibFunctions fd : funcs.getAllFunctionTables()) {
					double score = 0;
					for (CallEvidence c : sites) {
						FdFunction f = fd.getFunctionByBias(c.bias());
						if (f == null) {
							score = -1;
							break;
						}
						score += argumentScore(f, c.argRegs());
					}
					if (score > bestScore) {
						secondScore = bestScore;
						bestScore = score;
						best = fd;
					} else if (score > secondScore) {
						secondScore = score;
					}
				}
				int n = sites.size();
				if (best == null || bestScore / n < 0.75 || bestScore - Math.max(secondScore, 0) < Math.max(1.0, 0.25 * n)) {
					continue;
				}
				AmigaLibrary lib = ensureLibrary(best);
				if (lib == null) {
					continue;
				}
				if (key instanceof Address a) {
					recordVar(a, lib);
				} else if (key instanceof FieldKey f) {
					recordField(f, lib);
				} else {
					recordSmallDataVar((Long) key, lib);
				}
				inferredVars++;
				any = true;
			}
			return any;
		}

		boolean isLibraryAddress(Address addr) {
			for (AmigaLibrary lib : libs.values()) {
				if (lib.getBlock().contains(addr)) {
					return true;
				}
			}
			return false;
		}

		/** @return true if {@code addr} is a field of the base structure of the program's own library */
		boolean isOwnBaseField(Address addr) {
			for (AmigaLibrary lib : libs.values()) {
				if (lib.isOwn() && lib.isBaseField(addr) && !addr.equals(lib.getBase())) {
					return true;
				}
			}
			return false;
		}

		AmigaLibrary libraryAtBase(BigInteger value) {
			return value == null ? null : byBase.get(value.longValue() & 0xffffffffL);
		}

		void recordVar(Address addr, AmigaLibrary lib) {
			if (addr.getOffset() == ABS_EXEC_BASE || (isLibraryAddress(addr) && !isOwnBaseField(addr))) {
				return;
			}
			changed |= record(baseVars, conflictVars, addr, lib);
		}

		void recordIoRequestVar(Object var, AmigaLibrary device) {
			changed |= record(ioRequestVars, conflictIoRequestVars, var, device);
		}

		/** @return the device whose IORequest pointer variable {@code var} holds, or null */
		AmigaLibrary ioRequestDevice(Object var) {
			return ioRequestVars.get(var);
		}

		void recordSmallDataVar(long disp, AmigaLibrary lib) {
			changed |= record(smallDataVars, conflictSmallData, disp, lib);
		}

		private static <K> boolean record(Map<K, AmigaLibrary> vars, Set<K> conflicts, K key, AmigaLibrary lib) {
			if (conflicts.contains(key)) {
				return false;
			}
			AmigaLibrary old = vars.get(key);
			if (old == lib) {
				return false;
			}
			if (old != null) {
				// the variable holds different libraries at different times: not a base variable
				vars.remove(key);
				conflicts.add(key);
			} else {
				vars.put(key, lib);
			}
			return true;
		}

		/** vectors run with A6 = own base; the init function with D0 = own base and A6 = SysBase */
		void addOwnEntries(ResidentLibrary res, AmigaLibrary own) {
			for (Address vector : res.vectors()) {
				fixedEntryA6.put(vector, own);
			}
			if (res.initFunc() != null && exec != null) {
				fixedEntryA6.put(res.initFunc(), exec);
				fixedEntryD0.put(res.initFunc(), own);
			}
		}

		/**
		 * Turn MakeLibrary() calls seen in this pass into the program's own library, named
		 * after the resident that has no auto-init table.
		 * @return true if a library was created
		 */
		boolean createRequestedOwnLibraries(MessageLog log) {
			boolean any = false;
			for (MakeLibraryCall call : makeLibraryCalls.values()) {
				if (ownByVectorTable.containsKey(call.vectorTable()) || ownLibraryFactory == null) {
					continue;
				}
				List<Address> vectors;
				try {
					vectors = parseVectorTable(program, call.vectorTable());
				} catch (MemoryAccessException | AddressOutOfBoundsException e) {
					continue;
				}
				if (vectors.size() < 4) {
					continue;
				}
				ResidentLibrary named = manualResidents.size() == 1 ? manualResidents.get(0) : null;
				String name = named != null ? named.name()
						: String.format("library_%08x.library", call.vectorTable().getOffset());
				String key = named != null ? named.key() : name.replace('.', '_');
				ResidentLibrary res = new ResidentLibrary(key, name, named != null && named.device(), call.dataSize(),
					vectors, call.initFunc(), null);
				AmigaLibrary own = ownLibraryFactory.apply(res);
				if (own == null) {
					continue;
				}
				libs.put(own.getKey(), own);
				byBase.put(own.getBase().getOffset(), own);
				ownByVectorTable.put(call.vectorTable(), own);
				addOwnEntries(res, own);
				entryA6.putAll(fixedEntryA6);
				any = true;
			}
			return any;
		}

		void addOpener(Address function) {
			changed |= openers.add(function);
		}

		void observeCall(Address callee, Address site, AmigaLibrary a6) {
			observedCalls.computeIfAbsent(callee, x -> new HashMap<>()).put(site, a6);
		}

		/**
		 * A function gets a known A6 on entry if every flow reference to it comes from an
		 * analyzed call site, they all pass the same library and nothing else (a function
		 * pointer, an entry point) refers to it.
		 * @return true if the assumptions changed
		 */
		boolean updateEntryAssumptions() {
			ReferenceManager rm = program.getReferenceManager();
			SymbolTable st = program.getSymbolTable();
			Map<Address, AmigaLibrary> result = new HashMap<>();
			for (var e : observedCalls.entrySet()) {
				Address entry = e.getKey();
				Map<Address, AmigaLibrary> sites = e.getValue();
				Set<AmigaLibrary> values = new HashSet<>(sites.values());
				if (values.size() != 1 || values.contains(null) || st.isExternalEntryPoint(entry)) {
					continue;
				}
				boolean onlyKnownCallers = true;
				for (Reference ref : rm.getReferencesTo(entry)) {
					if (!ref.getReferenceType().isFlow() || !sites.containsKey(ref.getFromAddress())) {
						onlyKnownCallers = false;
						break;
					}
				}
				if (onlyKnownCallers) {
					result.put(entry, values.iterator().next());
				}
			}
			result.putAll(fixedEntryA6);
			boolean entriesChanged = !result.equals(entryA6);
			entryA6 = result;
			return entriesChanged;
		}

		/**
		 * Make {@code target} the primary call reference of a library call instruction,
		 * replacing analysis references to other library functions.
		 * @return false if the user has set a call reference that must be kept
		 */
		/** Remove library call references made by analysis, e.g. a guess from an earlier run. */
		void removeCallReference(Instruction instr) {
			ReferenceManager rm = program.getReferenceManager();
			for (Reference r : instr.getReferencesFrom()) {
				if (r.getReferenceType().isFlow() && r.getSource() != SourceType.USER_DEFINED &&
					isLibraryAddress(r.getToAddress())) {
					rm.delete(r);
				}
			}
		}

		boolean setCallReference(Instruction instr, Address target) {
			ReferenceManager rm = program.getReferenceManager();
			for (Reference r : instr.getReferencesFrom()) {
				if (!r.getReferenceType().isFlow()) {
					continue;
				}
				if (r.getSource() == SourceType.USER_DEFINED) {
					return false;
				}
				if (!r.getToAddress().equals(target) && isLibraryAddress(r.getToAddress())) {
					rm.delete(r);
				}
			}
			if (instr.getFlowType().isJump() && instr.getFlowOverride() == FlowOverride.NONE) {
				// jmp -x(a6) is a tail call; a call override reference only applies to calls
				instr.setFlowOverride(FlowOverride.CALL_RETURN);
			}
			Reference ref = rm.addMemoryReference(instr.getMinAddress(), target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
				SourceType.ANALYSIS, 0);
			rm.setPrimary(ref, true);
			return true;
		}

		/**
		 * Record the small-data base as the value of A4 in functions that access (d16,A4) and
		 * saw A4 equal to it everywhere, so that the decompiler resolves small-data globals.
		 * A different value already set for A4 at a function entry is left alone.
		 * @return the number of functions that got the value
		 */
		int storeSmallDataBase(MessageLog log) {
			if (a4Base == null) {
				return 0;
			}
			ProgramContext ctx = program.getProgramContext();
			Register a4 = program.getRegister("A4");
			BigInteger value = BigInteger.valueOf(a4Base);
			var fm = program.getFunctionManager();
			int count = 0;
			for (var e : a4ValuesByFunction.entrySet()) {
				Function func = fm.getFunctionAt(e.getKey());
				if (func == null || !e.getValue().equals(Set.of(a4Base))) {
					continue;
				}
				RegisterValue existing = ctx.getRegisterValue(a4, func.getEntryPoint());
				if (existing != null && existing.hasValue()) {
					if (!existing.getUnsignedValue().equals(value)) {
						continue; // set by the user or another analyzer
					}
				}
				try {
					for (AddressRange r : func.getBody()) {
						ctx.setValue(a4, r.getMinAddress(), r.getMaxAddress(), value);
					}
					count++;
				} catch (ContextChangeException ex) {
					log.appendMsg(String.format("Could not set A4 in %s: %s", func.getName(), ex.getMessage()));
				}
			}
			return count;
		}

		/**
		 * Name the fields of the program's own library base that hold other library bases,
		 * in the base structure the loader created ("BaseLib"), and apply it at the base.
		 */
		void describeOwnBaseStructures(MessageLog log) {
			for (AmigaLibrary own : libs.values()) {
				if (!own.isOwn()) {
					continue;
				}
				try {
					DataType dt = program.getDataTypeManager().getDataType(CategoryPath.ROOT, OWN_BASE_STRUCT);
					if (!(dt instanceof Structure)) {
						// no auto-init table for the loader to describe: make one like it
						Structure s = new StructureDataType(OWN_BASE_STRUCT, 0, program.getDataTypeManager());
						s.add(own.getBaseStruct() != null ? own.getBaseStruct() : ByteDataType.dataType, "base", null);
						dt = program.getDataTypeManager().addDataType(s, DataTypeConflictHandler.DEFAULT_HANDLER);
					}
					Structure struct = (Structure) dt;
					long size = own.getBlock().getEnd().subtract(own.getBase()) + 1;
					if (struct.getLength() < size) {
						struct.growStructure((int) (size - struct.getLength()));
					}
					for (var e : baseVars.entrySet()) {
						Address addr = e.getKey();
						if (!own.isBaseField(addr) || addr.equals(own.getBase())) {
							continue;
						}
						int offset = (int) addr.subtract(own.getBase());
						DataTypeComponent c = struct.getComponentContaining(offset);
						boolean replaceable = c == null || Undefined.isUndefined(c.getDataType()) ||
							(c.getOffset() == offset && OWN_BASE_PLACEHOLDER.equals(c.getFieldName()));
						if (!replaceable || offset + 4 > struct.getLength()) {
							continue;
						}
						AmigaLibrary lib = e.getValue();
						DataType ptr = lib.getBaseStruct() != null ? new PointerDataType(lib.getBaseStruct()) : PointerDataType.dataType;
						struct.replaceAtOffset(offset, ptr, 4, lib.getBaseVarName(), "library base, set by the library itself");
					}
					DataUtilities.createData(program, own.getBase(), struct, -1, false, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
					typeOwnBaseParameter(own, struct);
				} catch (Exception ex) {
					log.appendMsg(String.format("Could not describe the base of %s: %s", own.getDisplayName(), ex.getMessage()));
				}
			}
		}

		/**
		 * Give the vector functions that have no signature yet their base in A6, as the
		 * loader does for auto-init libraries.
		 */
		private void typeOwnBaseParameter(AmigaLibrary own, Structure struct) throws Exception {
			var fm = program.getFunctionManager();
			for (Address impl : own.getImplementations()) {
				Function func = fm.getFunctionAt(impl);
				if (func == null || func.getSignatureSource() != SourceType.DEFAULT || func.getParameterCount() > 0) {
					continue;
				}
				func.updateFunction(null, null, FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS,
					new ParameterImpl("base", new PointerDataType(struct), program.getRegister("A6"), program));
			}
			Function init = own.getInitFunction() != null ? fm.getFunctionAt(own.getInitFunction()) : null;
			if (init != null && init.getSignatureSource() == SourceType.DEFAULT && init.getParameterCount() == 0) {
				// called by MakeLibrary()/InitResident() with the new base in D0, like it_InitFunc from the loader
				DataType ptr = new PointerDataType(struct);
				DataType execBase = exec != null && exec.getBaseStruct() != null ? new PointerDataType(exec.getBaseStruct())
						: PointerDataType.dataType;
				init.updateFunction(null, new ReturnParameterImpl(ptr, program.getRegister("D0"), program),
					FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS,
					new ParameterImpl("lib", ptr, program.getRegister("D0"), program),
					new ParameterImpl("seglist", PointerDataType.dataType, program.getRegister("A0"), program),
					new ParameterImpl("SysBase", execBase, program.getRegister("A6"), program));
			}
		}

		/** Name and type structure fields found to hold a library base, unless they are defined. */
		void markupBaseFields(MessageLog log) {
			for (var e : fieldVars.entrySet()) {
				FieldKey key = e.getKey();
				AmigaLibrary lib = e.getValue();
				if (!(program.getDataTypeManager().getDataType(key.struct()) instanceof Structure struct) ||
					key.offset() + 4 > struct.getLength()) {
					continue;
				}
				DataTypeComponent c = struct.getComponentContaining((int) key.offset());
				boolean undefined = c == null || (Undefined.isUndefined(c.getDataType()) && c.getFieldName() == null);
				if (!undefined || (c != null && c.getOffset() != key.offset())) {
					continue;
				}
				try {
					DataType ptr = lib.getBaseStruct() != null ? new PointerDataType(lib.getBaseStruct()) : PointerDataType.dataType;
					struct.replaceAtOffset((int) key.offset(), ptr, 4, lib.getBaseVarName(), null);
				} catch (Exception ex) {
					log.appendMsg(String.format("Could not mark up library base field %s+%d: %s", key.struct(), key.offset(),
						ex.getMessage()));
				}
			}
		}

		/** Label and type the global variables found to hold a library base. */
		void markupBaseVariables(MessageLog log) {
			SymbolTable st = program.getSymbolTable();
			for (var e : baseVars.entrySet()) {
				Address addr = e.getKey();
				AmigaLibrary lib = e.getValue();
				if (ioDeviceFields.contains(addr)) {
					continue; // part of an IORequest structure
				}
				if (isOwnBaseField(addr)) {
					// a field of our own base: a label (found again by later runs), the type goes into the structure
					try {
						Symbol primary = st.getPrimarySymbol(addr);
						if (primary == null || primary.getSource() == SourceType.DEFAULT) {
							st.createLabel(addr, lib.getBaseVarName(), SourceType.ANALYSIS);
						}
					} catch (Exception ex) {
						log.appendMsg(String.format("Could not label library base field at %s: %s", addr, ex.getMessage()));
					}
					continue;
				}
				if (!program.getMemory().contains(addr) || program.getListing().getInstructionContaining(addr) != null) {
					continue;
				}
				try {
					Symbol primary = st.getPrimarySymbol(addr);
					if (primary == null || primary.getSource() == SourceType.DEFAULT) {
						String name = addr.getOffset() == ABS_EXEC_BASE ? "AbsExecBase" : lib.getBaseVarName();
						st.createLabel(addr, name, SourceType.ANALYSIS);
					}
					Data data = program.getListing().getDataAt(addr);
					if (data == null || Undefined.isUndefined(data.getDataType())) {
						DataType ptr = lib.getBaseStruct() != null ? new PointerDataType(lib.getBaseStruct()) : PointerDataType.dataType;
						DataUtilities.createData(program, addr, ptr, -1, false, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
					}
				} catch (Exception ex) {
					log.appendMsg(String.format("Could not mark up library base variable at %s: %s", addr, ex.getMessage()));
				}
			}
		}
	}

	/** @return the structure a pointer type points to (through typedefs), or null */
	static DataType pointee(DataType dt) {
		while (dt instanceof ghidra.program.model.data.TypeDef td) {
			dt = td.getBaseDataType();
		}
		if (!(dt instanceof ghidra.program.model.data.Pointer p) || p.getDataType() == null) {
			return null;
		}
		dt = p.getDataType();
		while (dt instanceof ghidra.program.model.data.TypeDef td) {
			dt = td.getBaseDataType();
		}
		return dt;
	}

	/**
	 * Constant propagation over one function that follows library bases through registers,
	 * global variables and OpenLibrary() results, and marks up library calls.
	 */
	private final class LibraryCallEvaluator extends ConstantPropagationContextEvaluator {
		private final Program program;
		private final Knowledge k;
		private final Address entry;
		private final Register a0, a1, a4, a6, d0, sp;
		private boolean entryHandled;
		/** offset of SP from its value at entry, at the instructions visited */
		private final Map<Address, Long> spOffsets = new HashMap<>();

		// state of the current instruction
		private AmigaLibrary loadedLib;
		private AmigaLibrary sourceRegLib;
		private AmigaLibrary returnedLib;
		private AmigaLibrary openedDevice;
		private Varnode ioRequest;
		private Object ioRequestVar;
		private final List<Address> writes = new ArrayList<>();

		/**
		 * @param entry the function entry point, or the start of a flow through code that
		 *        belongs to no function
		 */
		LibraryCallEvaluator(Program program, Address entry, Knowledge k, TaskMonitor monitor) {
			super(monitor, true);
			this.program = program;
			this.k = k;
			this.entry = entry;
			a0 = program.getRegister("A0");
			a1 = program.getRegister("A1");
			a4 = program.getRegister("A4");
			a6 = program.getRegister("A6");
			d0 = program.getRegister("D0");
			sp = program.getCompilerSpec().getStackPointer();
		}

		private AmigaLibrary libraryIn(VarnodeContext context, Register reg) {
			return k.libraryAtBase(context.getValue(reg, false));
		}

		private void setLibrary(VarnodeContext context, Register reg, AmigaLibrary lib) {
			context.setValue(reg, BigInteger.valueOf(lib.getBase().getOffset()));
		}

		@Override
		public boolean evaluateContextBefore(VarnodeContext context, Instruction instr) {
			loadedLib = null;
			sourceRegLib = null;
			returnedLib = null;
			openedDevice = null;
			ioRequest = null;
			ioRequestVar = null;
			writes.clear();

			Varnode spValue = context.getRegisterVarnodeValue(sp);
			if (spValue != null && context.isStackSymbolicSpace(spValue)) {
				spOffsets.put(instr.getMinAddress(), (long) (int) spValue.getOffset());
			}

			if (!entryHandled) {
				entryHandled = true;
				if (instr.getMinAddress().equals(entry)) {
					AmigaLibrary lib = k.entryA6.get(entry);
					if (lib != null && libraryIn(context, a6) == null) {
						setLibrary(context, a6, lib);
					}
					AmigaLibrary d0Lib = k.fixedEntryD0.get(entry);
					if (d0Lib != null) {
						setLibrary(context, d0, d0Lib);
					}
					if (k.a4Base != null && context.getValue(a4, false) == null) {
						context.setValue(a4, BigInteger.valueOf(k.a4Base));
					}
				}
			}

			for (int op = 0; op < instr.getNumOperands(); op++) {
				if (smallDataDisplacement(instr, op) != null) {
					BigInteger a4Value = context.getValue(a4, false);
					if (a4Value != null) {
						long v = a4Value.longValue() & 0xffffffffL;
						k.a4Constants.merge(v, 1, Integer::sum);
						k.a4ValuesByFunction.computeIfAbsent(entry, x -> new HashSet<>()).add(v);
					} else {
						k.a4SymbolicUsers.add(entry);
						k.a4ValuesByFunction.computeIfAbsent(entry, x -> new HashSet<>()).add(null);
					}
					break;
				}
			}

			String mnemonic = instr.getMnemonicString().toLowerCase();
			if (mnemonic.equals("jsr") || mnemonic.equals("jmp")) {
				// jsr (-6,A6) is a single compound operand: [Scalar(d16), Register(An)]
				Object[] objs = instr.getOpObjects(0);
				if (objs.length == 2 && objs[0] instanceof Scalar disp && objs[1] instanceof Register reg && isAddressRegister(reg)) {
					libraryCall(context, instr, reg, (int) disp.getSignedValue());
					return false;
				}
			}

			FlowType flow = instr.getFlowType();
			if (flow.isCall() || flow.isJump()) {
				// remember A6 at calls (and tail jumps) to other functions of the program
				for (Address target : instr.getFlows()) {
					Function callee = program.getFunctionManager().getFunctionAt(target);
					if (callee != null && !target.equals(entry) && !k.isLibraryAddress(target)) {
						k.observeCall(target, instr.getMinAddress(), libraryIn(context, a6));
						BigInteger a4Value = context.getValue(a4, false);
						if (a4Value != null && flow.isCall()) {
							// startup code often sets A4 and only passes it on to its callees
							k.a4Constants.merge(a4Value.longValue() & 0xffffffffL, 1, Integer::sum);
						}
						if (flow.isCall() && k.openers.contains(target)) {
							returnedLib = libraryNamedByArgument(context);
							if (returnedLib == null) {
								k.addOpener(entry); // a wrapper of a wrapper
							}
						}
					}
				}
			}

			if (isMoveLong(mnemonic)) {
				Register src = singleRegister(instr, 0);
				if (src != null) {
					sourceRegLib = libraryIn(context, src);
				} else {
					Long disp = smallDataDisplacement(instr, 0);
					if (disp != null) {
						Object key = smallDataKey(context, disp);
						loadedLib = key instanceof Address a ? k.baseVars.get(a) : k.smallDataVars.get(disp);
					}
					// io_Device of an IORequest whose pointer was loaded from a known variable
					Object[] objs = instr.getOpObjects(0);
					if (objs.length == 2 && objs[0] instanceof Scalar d && d.getSignedValue() == IO_DEVICE &&
						objs[1] instanceof Register base && isAddressRegister(base) && !base.equals(a4)) {
						Object var = findBaseVariable(context, instr, base);
						AmigaLibrary dev = var != null ? k.ioRequestDevice(var) : null;
						if (dev != null) {
							loadedLib = dev;
						}
					}
					// absolute source operand
					for (Address addr : absoluteOperandAddresses(instr, 0)) {
						AmigaLibrary lib = k.baseVars.get(addr);
						if (lib != null) {
							loadedLib = lib;
						}
					}
					// a field of a structure whose type is known
					FieldKey field = fieldOf(context, instr, 0);
					if (field != null) {
						AmigaLibrary lib = k.fieldLibrary(field);
						if (lib != null) {
							loadedLib = lib;
						}
					}
				}
			}
			return false;
		}

		private void libraryCall(VarnodeContext context, Instruction instr, Register reg, int bias) {
			if (bias >= 0) {
				return;
			}
			AmigaLibrary lib = libraryIn(context, reg);
			if (lib == null) {
				CallEvidence ev = new CallEvidence(bias, argumentRegistersSetBefore(instr));
				Object var = findBaseVariable(context, instr, reg);
				if (var != null) {
					k.evidence.computeIfAbsent(var, x -> new HashMap<>()).put(instr.getMinAddress(), ev);
				}
				if (reg.equals(a6)) {
					k.unresolved.putIfAbsent(instr.getMinAddress(), ev);
				}
				return;
			}
			FdFunction func = lib.getFunction(bias);
			if (func == null) {
				// A6 is known, but its description has no function here: drop an older guess
				k.missingFunctions.putIfAbsent(instr.getMinAddress(), lib.getDisplayName() + " " + bias);
				k.removeCallReference(instr);
				return;
			}
			if (k.setCallReference(instr, lib.getFunctionAddress(bias))) {
				k.resolvedSites.add(instr.getMinAddress());
			}
			if (lib == k.exec && OPEN_FUNCTIONS.contains(func.getName(false))) {
				returnedLib = libraryNamedBy(context, a1);
				if (returnedLib == null && context.getValue(a1, false) == null) {
					k.addOpener(entry); // the name comes from elsewhere, likely our caller
				}
			} else if (lib == k.exec && "MakeLibrary".equals(func.getName(false))) {
				// MakeLibrary(vectors A0, structure A1, init A2, dataSize D0, segList D1)
				BigInteger table = context.getValue(a0, false);
				if (table != null) {
					Address tableAddr = k.toAddress(table.longValue());
					AmigaLibrary own = k.ownByVectorTable.get(tableAddr);
					if (own != null) {
						returnedLib = own;
					} else if (program.getMemory().contains(tableAddr)) {
						BigInteger size = context.getValue(d0, false);
						BigInteger init = context.getValue(program.getRegister("A2"), false);
						Address initAddr = init != null ? k.toAddress(init.longValue()) : null;
						k.makeLibraryCalls.putIfAbsent(tableAddr, new MakeLibraryCall(tableAddr,
							size != null ? size.longValue() & 0xffffffffL : 0,
							initAddr != null && program.getMemory().contains(initAddr) ? initAddr : null));
					}
				}
			} else if (lib == k.exec && OPEN_DEVICE.equals(func.getName(false))) {
				openedDevice = libraryNamedBy(context, a0);
				if (openedDevice != null) {
					ioRequest = context.getValue(context.getRegisterVarnode(a1), null);
					ioRequestVar = findIoRequestVariable(instr);
				}
			}
		}

		/**
		 * OpenDevice() stored the device base in ioRequest->io_Device: remember it for a static
		 * IORequest, for the IORequest pointer variable, and in this flow's memory state (which
		 * covers IORequests on the stack).
		 */
		private void deviceOpened(VarnodeContext context, Instruction instr) {
			k.openedDevices.add(instr.getMinAddress());
			if (ioRequestVar != null) {
				k.recordIoRequestVar(ioRequestVar, openedDevice);
			}
			if (ioRequest == null || ioRequest.isRegister() || ioRequest.isUnique()) {
				return;
			}
			int spaceId = context.isConstant(ioRequest)
					? program.getAddressFactory().getDefaultAddressSpace().getSpaceID()
					: ioRequest.getSpace();
			if (context.isConstant(ioRequest)) {
				Address field = k.toAddress(ioRequest.getOffset() + IO_DEVICE);
				if (program.getMemory().contains(field) && !k.isLibraryAddress(field)) {
					k.ioDeviceFields.add(field);
					k.recordVar(field, openedDevice);
				}
			}
			try {
				Varnode field = context.getVarnode(spaceId, ioRequest.getOffset() + IO_DEVICE, 4);
				context.putValue(field, context.createConstantVarnode(openedDevice.getBase().getOffset(), 4), false);
			} catch (RuntimeException e) {
				// unusual address: the flow just does not learn the value
			}
		}

		/**
		 * Look back from OpenDevice() for the variable that holds the IORequest pointer in A1:
		 * the variable A1 was loaded from, or the variable the same value was stored to.
		 * @return the variable's Address, its A4 displacement (Long), or null
		 */
		private Object findIoRequestVariable(Instruction call) {
			Register reg = a1;
			Object stored = null;
			Instruction p = call;
			for (int i = 0; i < 24 && (p = previousInFlow(p)) != null; i++) {
				if (!isMoveLong(p.getMnemonicString().toLowerCase())) {
					if (writesRegister(p, reg)) {
						break;
					}
					continue;
				}
				Register src = singleRegister(p, 0);
				if (stored == null && reg.equals(src)) {
					stored = operandVariable(p, 1); // move.l d0,_TimerIO
				}
				if (!writesRegister(p, reg)) {
					continue;
				}
				if (src != null) {
					reg = src; // movea.l d0,a1
					continue;
				}
				Object var = operandVariable(p, 0);
				return var != null ? var : stored;
			}
			return stored;
		}

		/** @return the variable an absolute, (d16,A4) or structure field operand refers to, or null */
		private Object operandVariable(Instruction instr, int op) {
			Long disp = smallDataDisplacement(instr, op);
			if (disp != null) {
				return k.a4Base != null ? k.toAddress(k.a4Base + disp) : disp;
			}
			List<Address> addrs = absoluteOperandAddresses(instr, op);
			if (addrs.size() == 1) {
				return addrs.get(0);
			}
			return fieldOf(null, instr, op);
		}

		// ---- structure fields

		/** an (d16,An) or (An) memory operand */
		private record MemOperand(Register base, long disp) {
		}

		private MemOperand memOperand(Instruction instr, int op) {
			if (instr.getNumOperands() <= op) {
				return null;
			}
			Object[] objs = instr.getOpObjects(op);
			if (objs.length == 2 && objs[0] instanceof Scalar d && objs[1] instanceof Register reg &&
				(isAddressRegister(reg) || reg.equals(sp))) {
				return new MemOperand(reg, d.getSignedValue());
			}
			if (objs.length == 1 && objs[0] instanceof Register reg && (isAddressRegister(reg) || reg.equals(sp)) &&
				instr.getDefaultOperandRepresentation(op).startsWith("(")) {
				return new MemOperand(reg, 0);
			}
			return null;
		}

		/**
		 * @param context the state at {@code instr}, or null
		 * @return the structure field operand {@code op} of {@code instr} accesses, if the
		 *         type its base register points to is known
		 */
		private FieldKey fieldOf(VarnodeContext context, Instruction instr, int op) {
			MemOperand mem = memOperand(instr, op);
			if (mem == null || mem.base().equals(a4) || mem.base().equals(sp)) {
				return null;
			}
			Structure struct = structIn(context, instr, mem.base(), 0);
			return struct != null ? fieldKey(struct, mem.disp()) : null;
		}

		/** @return the key of the field at {@code offset}, inside nested structures */
		private FieldKey fieldKey(Structure struct, long offset) {
			for (int depth = 0; depth < 8; depth++) {
				if (offset < 0 || offset >= struct.getLength()) {
					return null;
				}
				DataTypeComponent c = struct.getComponentContaining((int) offset);
				DataType dt = c != null ? c.getDataType() : null;
				while (dt instanceof ghidra.program.model.data.TypeDef td) {
					dt = td.getBaseDataType();
				}
				if (!(dt instanceof Structure inner) || c.isBitFieldComponent()) {
					break;
				}
				offset -= c.getOffset();
				struct = inner;
			}
			return new FieldKey(struct.getPathName(), offset);
		}

		/** @return the structure the pointer field at {@code offset} points to, or null */
		private Structure fieldPointee(Structure struct, long offset) {
			if (struct == null || offset < 0 || offset >= struct.getLength()) {
				return null;
			}
			DataTypeComponent c = struct.getComponentContaining((int) offset);
			if (c == null) {
				return null;
			}
			DataType dt = c.getDataType();
			while (dt instanceof ghidra.program.model.data.TypeDef td) {
				dt = td.getBaseDataType();
			}
			if (dt instanceof Structure inner && c.getOffset() != offset) {
				return fieldPointee(inner, offset - c.getOffset());
			}
			return c.getOffset() == offset && pointee(dt) instanceof Structure target ? target : null;
		}

		/**
		 * @param context the state at {@code at}, or null
		 * @return the structure {@code reg} points to before {@code at}: from the function's
		 *         parameter types, or from where the pointer was loaded (a typed global or
		 *         small-data variable, a stack parameter, a pointer field of a structure)
		 */
		private Structure structIn(VarnodeContext context, Instruction at, Register reg, int depth) {
			if (depth > 4) {
				return null;
			}
			Function func = program.getFunctionManager().getFunctionContaining(at.getMinAddress());
			if (context != null) {
				// still the value it had on entry, on every path here
				Varnode v = context.getRegisterVarnodeValue(reg);
				if (v != null && context.isSymbol(v) && !context.isStackSymbolicSpace(v) && v.getOffset() == 0) {
					Register entryReg = program.getRegister(v.getAddress().getAddressSpace().getName());
					if (entryReg != null) {
						return parameterStruct(func, entryReg);
					}
				}
			}
			Instruction p = at;
			Long slot = null; // following a value kept in a local stack slot instead of reg
			for (int i = 0; i < 64; i++) {
				Instruction prev = p.getPrevious();
				if (prev == null || !p.getMinAddress().equals(prev.getFallThrough())) {
					// start of the flow: the function entry gets its value from the caller
					return slot == null && func != null && p.getMinAddress().equals(func.getEntryPoint())
							? parameterStruct(func, reg)
							: null;
				}
				p = prev;
				if (slot != null) {
					MemOperand dst = memOperand(p, 1);
					Long spOffset = spOffsets.get(p.getMinAddress());
					if (dst != null && dst.base().equals(sp) && spOffset != null && spOffset + dst.disp() == slot) {
						if (!isMoveLong(p.getMnemonicString().toLowerCase())) {
							return null;
						}
						Register src = singleRegister(p, 0);
						if (src == null) {
							return sourceStruct(func, p, depth);
						}
						reg = src;
						slot = null;
					}
					continue;
				}
				if (p.getFlowType().isCall() && isScratch(reg)) {
					return null; // the call may have changed it
				}
				if (!writesRegister(p, reg)) {
					continue;
				}
				if (!isMoveLong(p.getMnemonicString().toLowerCase())) {
					return null;
				}
				Register src = singleRegister(p, 0);
				if (src != null) {
					reg = src;
					continue;
				}
				MemOperand mem = memOperand(p, 0);
				Long spOffset = spOffsets.get(p.getMinAddress());
				if (mem != null && mem.base().equals(sp) && spOffset != null && spOffset + mem.disp() < 0) {
					slot = spOffset + mem.disp(); // a local: find where it was stored
					continue;
				}
				return sourceStruct(func, p, depth);
			}
			return null;
		}

		/**
		 * @return the structure the pointer that {@code p} loads (its operand 0) points to:
		 *         a typed global or small-data variable, a stack parameter, a pointer field
		 */
		private Structure sourceStruct(Function func, Instruction p, int depth) {
			List<Address> abs = absoluteOperandAddresses(p, 0);
			if (abs.size() == 1) {
				return dataStruct(abs.get(0));
			}
			MemOperand mem = memOperand(p, 0);
			if (mem == null) {
				return null;
			}
			if (mem.base().equals(a4)) {
				if (k.a4Base != null) {
					return dataStruct(k.toAddress(k.a4Base + mem.disp()));
				}
				for (Reference r : p.getOperandReferences(0)) {
					if (r.isMemoryReference()) {
						return dataStruct(r.getToAddress());
					}
				}
				return null;
			}
			if (mem.base().equals(sp)) {
				Long spOffset = spOffsets.get(p.getMinAddress());
				return spOffset != null ? stackParameterStruct(func, spOffset + mem.disp()) : null;
			}
			return fieldPointee(structIn(null, p, mem.base(), depth + 1), mem.disp());
		}

		private boolean isScratch(Register reg) {
			String n = reg.getName().toUpperCase();
			return n.equals("D0") || n.equals("D1") || n.equals("A0") || n.equals("A1");
		}

		private Structure parameterStruct(Function func, Register reg) {
			if (func == null) {
				return null;
			}
			for (var param : func.getParameters()) {
				Register r = param.getRegister();
				if (r != null && (r.equals(reg) || reg.contains(r) || r.contains(reg))) {
					return pointee(param.getDataType()) instanceof Structure s ? s : null;
				}
			}
			return null;
		}

		private Structure stackParameterStruct(Function func, long offset) {
			if (func == null) {
				return null;
			}
			for (var param : func.getParameters()) {
				if (param.isStackVariable() && param.getStackOffset() == offset) {
					return pointee(param.getDataType()) instanceof Structure s ? s : null;
				}
			}
			return null;
		}

		private Structure dataStruct(Address addr) {
			Data data = program.getListing().getDataAt(addr);
			return data != null && pointee(data.getDataType()) instanceof Structure s ? s : null;
		}

		/**
		 * At a call to a library-opening wrapper: the library named by a string passed in
		 * A0, A1, D0, D1 or as the first stack argument.
		 */
		private AmigaLibrary libraryNamedByArgument(VarnodeContext context) {
			for (String r : new String[] { "A1", "A0", "D1", "D0" }) {
				BigInteger ptr = context.getValue(program.getRegister(r), false);
				AmigaLibrary lib = ptr != null ? libraryNamedAt(ptr.longValue(), false) : null;
				if (lib != null) {
					return lib;
				}
			}
			Long top = stackTop(context);
			return top != null ? libraryNamedAt(top, false) : null;
		}

		/** @return the constant on top of the stack, or null */
		private Long stackTop(VarnodeContext context) {
			try {
				Register sp = context.getStackRegister();
				Varnode spValue = context.getValue(context.getRegisterVarnode(sp), null);
				if (spValue == null || spValue.isConstant() || spValue.isRegister()) {
					return null;
				}
				Varnode top = context.getValue(new Varnode(spValue.getAddress(), 4), null);
				return top != null && context.isConstant(top) ? top.getOffset() : null;
			} catch (RuntimeException e) {
				return null;
			}
		}

		/** @return the library whose name is the string pointed to by {@code reg} */
		private AmigaLibrary libraryNamedBy(VarnodeContext context, Register reg) {
			BigInteger ptr = context.getValue(reg, false);
			return ptr != null ? libraryNamedAt(ptr.longValue(), true) : null;
		}

		/** @return the library named by the C string at {@code ptr}, creating its block if needed */
		private AmigaLibrary libraryNamedAt(long ptr, boolean reportUnknown) {
			Address addr = k.toAddress(ptr);
			if (!program.getMemory().contains(addr) || k.isLibraryAddress(addr)) {
				return null;
			}
			String name = readCString(addr);
			if (name == null || !(name.endsWith(".library") || name.endsWith(".resource") || name.endsWith(".device"))) {
				return null;
			}
			FdLibFunctions fd = funcsList.getFunctionTableByLibName(name);
			AmigaLibrary lib = fd != null ? k.ensureLibrary(fd) : null;
			if (lib == null && reportUnknown) {
				k.missingLibs.add(name);
			}
			return lib;
		}

		private String readCString(Address addr) {
			return AmigaHunkAnalyzer.readCString(program, addr);
		}

		@Override
		public boolean evaluateReference(VarnodeContext context, Instruction instr, int pcodeop, Address address,
				int size, DataType dataType, RefType refType) {
			if (address != null && address.isMemoryAddress()) {
				if (refType.isRead()) {
					AmigaLibrary lib = k.baseVars.get(address);
					if (lib != null) {
						loadedLib = lib;
					}
				}
				if (refType.isWrite()) {
					writes.add(address);
				}
			}
			return super.evaluateReference(context, instr, pcodeop, address, size, dataType, refType);
		}

		@Override
		public boolean evaluateContext(VarnodeContext context, Instruction instr) {
			if (returnedLib != null) {
				setLibrary(context, d0, returnedLib);
				k.openedBases.add(instr.getMinAddress());
			}
			if (openedDevice != null) {
				deviceOpened(context, instr);
			}

			if (isMoveLong(instr.getMnemonicString().toLowerCase())) {
				AmigaLibrary lib = sourceRegLib != null ? sourceRegLib : loadedLib;
				if (lib != null) {
					// a store to an absolute address is a plain COPY in p-code and is not
					// reported through evaluateReference(), so also use the operand itself
					Set<Address> targets = new LinkedHashSet<>(writes);
					targets.addAll(absoluteOperandAddresses(instr, 1));
					for (Address w : targets) {
						k.recordVar(w, lib);
					}
					Long disp = smallDataDisplacement(instr, 1);
					if (disp != null) {
						Object key = smallDataKey(context, disp);
						if (key instanceof Address a) {
							k.recordVar(a, lib);
						} else {
							k.recordSmallDataVar(disp, lib);
						}
					}
					FieldKey field = fieldOf(context, instr, 1);
					if (field != null) {
						k.recordField(field, lib);
					}
					Register dst = singleRegister(instr, 1);
					if (dst != null && sourceRegLib == null) {
						// loaded from a base variable: memory contents are not constant to the propagator
						setLibrary(context, dst, lib);
					}
				}
			}
			return super.evaluateContext(context, instr);
		}

		/**
		 * @return the address of the small-data variable (d16,A4) if A4 is known here or
		 *         program-wide, otherwise the displacement
		 */
		private Object smallDataKey(VarnodeContext context, long disp) {
			BigInteger a4Value = context.getValue(a4, false);
			if (a4Value != null) {
				return k.toAddress(a4Value.longValue() + disp);
			}
			return k.a4Base != null ? k.toAddress(k.a4Base + disp) : (Object) disp;
		}

		/** @return the instruction that falls through to {@code instr}, unless it is a call */
		private Instruction previousInFlow(Instruction instr) {
			Instruction prev = instr.getPrevious();
			if (prev == null || !instr.getMinAddress().equals(prev.getFallThrough()) || prev.getFlowType().isCall()) {
				return null;
			}
			return prev;
		}

		private boolean writesRegister(Instruction instr, Register reg) {
			for (Object o : instr.getResultObjects()) {
				if (o instanceof Register r && (r.equals(reg) || r.contains(reg))) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Look back in straight-line code for where {@code reg} was loaded from a variable.
		 * @return the variable's Address, its A4 displacement (Long), or null
		 */
		private Object findBaseVariable(VarnodeContext context, Instruction instr, Register reg) {
			Instruction p = instr;
			for (int i = 0; i < 16 && (p = previousInFlow(p)) != null; i++) {
				if (!writesRegister(p, reg)) {
					continue;
				}
				if (!isMoveLong(p.getMnemonicString().toLowerCase())) {
					return null;
				}
				Register src = singleRegister(p, 0);
				if (src != null) {
					reg = src; // movea.l a1,a6: follow the copy
					continue;
				}
				return operandVariable(p, 0);
			}
			return null;
		}

		/** @return names of the registers written in the straight-line code before {@code instr} */
		private Set<String> argumentRegistersSetBefore(Instruction instr) {
			Set<String> regs = new HashSet<>();
			Instruction p = instr;
			for (int i = 0; i < 12 && (p = previousInFlow(p)) != null; i++) {
				for (Object o : p.getResultObjects()) {
					if (o instanceof Register r) {
						regs.add(r.getName().toUpperCase());
					}
				}
			}
			return regs;
		}

		/** @return the memory addresses of operand {@code op} if it uses absolute addressing */
		private List<Address> absoluteOperandAddresses(Instruction instr, int op) {
			List<Address> result = new ArrayList<>();
			if (instr.getNumOperands() <= op) {
				return result;
			}
			Object[] objs = instr.getOpObjects(op);
			if (objs.length != 1 || objs[0] instanceof Register || (OperandType.isScalar(instr.getOperandType(op)) &&
				!OperandType.isAddress(instr.getOperandType(op)))) {
				return result; // register direct or immediate
			}
			for (Reference ref : instr.getOperandReferences(op)) {
				if (ref.isMemoryReference() && !ref.getReferenceType().isFlow()) {
					result.add(ref.getToAddress());
				}
			}
			if (result.isEmpty() && objs[0] instanceof Address addr && addr.isMemoryAddress()) {
				result.add(addr);
			}
			return result;
		}

		private boolean isMoveLong(String mnemonic) {
			return mnemonic.equals("move.l") || mnemonic.equals("movea.l");
		}

		private boolean isAddressRegister(Register reg) {
			String n = reg.getName();
			return n.length() == 2 && n.charAt(0) == 'A' && Character.isDigit(n.charAt(1));
		}

		/** @return the register if operand {@code op} is a plain 32-bit data or address register */
		private Register singleRegister(Instruction instr, int op) {
			if (instr.getNumOperands() <= op) {
				return null;
			}
			Object[] objs = instr.getOpObjects(op);
			if (objs.length == 1 && objs[0] instanceof Register reg && reg.getBitLength() == 32) {
				return reg;
			}
			return null;
		}

		/**
		 * @return the displacement if operand {@code op} is a small-data access (d16,A4),
		 *         otherwise null. Small-data code keeps A4 constant, so the displacement
		 *         identifies the variable even where A4's value is unknown.
		 */
		private Long smallDataDisplacement(Instruction instr, int op) {
			if (instr.getNumOperands() <= op) {
				return null;
			}
			Object[] objs = instr.getOpObjects(op);
			if (objs.length == 2 && objs[0] instanceof Scalar disp && objs[1] instanceof Register reg &&
				Objects.equals(reg, a4)) {
				return disp.getSignedValue();
			}
			return null;
		}
	}
}
