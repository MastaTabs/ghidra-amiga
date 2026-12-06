package amiga;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.SignedCharDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import hunk.HunkDebugSrc6;
import hunk.HunkDebugSrc6.Ctx;
import hunk.HunkDebugSrc6.Member;
import hunk.HunkDebugSrc6.Tag;
import hunk.HunkDebugSrc6.TagKind;
import hunk.HunkDebugSrc6.Type;
import hunk.HunkDebugSrc6.Variable;

/**
 * Applies the types and variables of SAS/C SRC6 debug information: struct, union, enum
 * and typedef data types (in the "/SAS-C" category), the types of global variables (found
 * by their HUNK_SYMBOL names, since the linker does not update their debug offsets),
 * function signatures and stack locals.
 * <p>
 * Parameters: a function whose entry is a "@name" symbol takes register arguments
 * (__regargs, or the PARMS=REGISTER default): the first two integral arguments in D0/D1,
 * the first two pointers in A0/A1, the others on the stack. Other functions take all
 * arguments on the stack, from offset 4. __asm functions name their registers only in
 * the source, so they are left alone.
 */
final class AmigaSrc6Types {
	static final CategoryPath CATEGORY = new CategoryPath("/SAS-C");

	private final Program program;
	private final DataTypeManager dtm;
	private final Map<Tag, DataType> tagTypes = new IdentityHashMap<>();
	private final Map<Tag, String> tagNames = new IdentityHashMap<>();
	private final Map<Variable, DataType> typedefTypes = new IdentityHashMap<>();
	private String unit = "";
	int types;
	int globals;
	int signatures;
	int locals;

	AmigaSrc6Types(Program program) {
		this.program = program;
		this.dtm = program.getDataTypeManager();
	}

	/** applies one unit; its functions must exist already */
	void apply(HunkDebugSrc6 info, Address hunkBase, int hunkSize) {
		tagTypes.clear();
		tagNames.clear();
		typedefTypes.clear();
		String file = info.getSourceFile();
		unit = file.substring(Math.max(file.lastIndexOf('/'), file.lastIndexOf(':')) + 1).replaceAll("\\W", "_");

		for (Variable td : info.getTypedefs()) {
			resolve(typedefType(td));
		}
		for (Tag tag : info.getTags()) {
			resolve(tagType(tag));
		}
		for (Variable v : info.getExterns()) {
			applyGlobal(v);
		}
		for (Variable v : info.getStatics()) {
			applyGlobal(v);
		}
		List<Function> funcs = new ArrayList<>();
		int reg = 0, stack = 0;
		for (HunkDebugSrc6.Function f : info.getFunctions()) {
			long offset = info.getBaseOffset() + f.codeOffset();
			Function func = f.returnType() != null && offset < hunkSize
					? program.getFunctionManager().getFunctionAt(hunkBase.add(offset))
					: null;
			funcs.add(func);
			if (func != null) {
				Boolean r = symbolRegArgs(func.getEntryPoint(), f.name());
				reg += Boolean.TRUE.equals(r) ? 1 : 0;
				stack += Boolean.FALSE.equals(r) ? 1 : 0;
			}
		}
		// functions without symbols (statics) follow the unit's PARMS option
		boolean unitRegArgs = reg != stack ? reg > stack : programRegArgs();
		for (int i = 0; i < funcs.size(); i++) {
			if (funcs.get(i) != null) {
				applySignature(funcs.get(i), info.getFunctions().get(i), unitRegArgs);
				applyLocals(funcs.get(i), info.getFunctions().get(i));
			}
		}
	}

	private void resolve(DataType dt) {
		if (dt == null || dtm.contains(dt) || !dt.getCategoryPath().equals(CATEGORY)) {
			return;
		}
		boolean known = dtm.getDataType(CATEGORY, dt.getName()) != null;
		// a full definition replaces a struct that an earlier unit only declared
		dtm.resolve(dt, DataTypeConflictHandler.REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER);
		if (!known) {
			types++;
		}
	}

	/**
	 * @return a type of this name that an earlier unit defined, so that every unit's copy of
	 *         a header's types becomes one type; null if there is none or this unit has to
	 *         complete it
	 */
	private DataType known(String name, Class<?> kind, boolean complete) {
		DataType dt = dtm.getDataType(CATEGORY, name);
		if (dt == null || !kind.isInstance(dt)) {
			return null;
		}
		boolean empty = dt instanceof Composite c && c.isNotYetDefined();
		return empty && complete ? null : dt;
	}

	// ---- types

	DataType toDataType(Type t) {
		DataType dt;
		if (t.typedef() != null) {
			dt = typedefType(t.typedef());
		} else if (t.tag() != null) {
			dt = tagType(t.tag());
		} else {
			dt = basicType(t);
		}
		List<Ctx> ctx = t.ctx();
		for (int i = ctx.size() - 1; i >= 0; i--) {
			dt = derive(ctx.get(i), dt);
		}
		return t.pointer() ? new PointerDataType(dt, 4, dtm) : dt;
	}

	private static DataType basicType(Type t) {
		switch (t.basic()) {
			case Type.CHAR:
				return t.isUnsigned() ? UnsignedCharDataType.dataType
						: t.isSigned() ? SignedCharDataType.dataType : CharDataType.dataType;
			case Type.SHORT:
				return t.isUnsigned() ? UnsignedShortDataType.dataType : ShortDataType.dataType;
			case Type.INT:
				if (t.isSized()) {
					return t.isUnsigned() ? UnsignedLongDataType.dataType : LongDataType.dataType;
				}
				return t.isUnsigned() ? UnsignedIntegerDataType.dataType : IntegerDataType.dataType;
			case Type.FLOAT:
				return FloatDataType.dataType;
			case Type.DOUBLE:
				return DoubleDataType.dataType;
			case Type.VOID:
				return VoidDataType.dataType;
			default:
				return Undefined4DataType.dataType;
		}
	}

	private DataType derive(Ctx ctx, DataType dt) {
		switch (ctx.kind()) {
			case POINTER:
				return new PointerDataType(dt, 4, dtm);
			case ARRAY:
				if (dt.getLength() <= 0) {
					return dt;
				}
				return new ArrayDataType(dt, Math.max(ctx.length(), 0), dt.getLength(), dtm);
			case FUNCTION:
			default:
				String name = "func_" + dt.getName().replaceAll("\\W+", "_").replaceAll("_+$", "");
				FunctionDefinitionDataType fd = new FunctionDefinitionDataType(CATEGORY, name, dtm);
				fd.setReturnType(dt);
				return fd;
		}
	}

	private DataType typedefType(Variable td) {
		DataType dt = typedefTypes.get(td);
		if (dt != null) {
			return dt;
		}
		Type t = td.type();
		dt = known(td.name(), DataType.class, true);
		if (dt != null) {
			typedefTypes.put(td, dt);
			return dt;
		}
		if (t.tag() != null && t.typedef() == null && !t.pointer() && t.ctx().isEmpty() && t.tag().getName().isEmpty() &&
			!tagTypes.containsKey(t.tag())) {
			// typedef struct { ... } name: name the struct
			tagNames.put(t.tag(), td.name());
			dt = tagType(t.tag());
		} else {
			DataType target = toDataType(t);
			dt = target.getName().equals(td.name()) ? target : new TypedefDataType(CATEGORY, td.name(), target, dtm);
		}
		typedefTypes.put(td, dt);
		return dt;
	}

	private DataType tagType(Tag tag) {
		DataType dt = tagTypes.get(tag);
		if (dt != null) {
			return dt;
		}
		String name = tagNames.getOrDefault(tag, tag.getName());
		if (name.isEmpty()) {
			name = String.format("anon_%s_%s_%x", tag.getKind().name().toLowerCase(), unit, tag.getId());
		} else {
			Class<?> kind = switch (tag.getKind()) {
				case STRUCT -> ghidra.program.model.data.Structure.class;
				case UNION -> ghidra.program.model.data.Union.class;
				case ENUM -> ghidra.program.model.data.Enum.class;
			};
			dt = known(name, kind, tag.getSize() > 0);
			if (dt != null) {
				tagTypes.put(tag, dt);
				return dt;
			}
		}
		if (tag.getKind() == TagKind.ENUM) {
			int size = tag.getSize() == 1 || tag.getSize() == 2 || tag.getSize() == 8 ? tag.getSize() : 4;
			EnumDataType e = new EnumDataType(CATEGORY, name, size, dtm);
			for (Variable v : tag.getEnumerators()) {
				try {
					e.add(v.name(), v.offset());
				} catch (IllegalArgumentException ex) {
					// duplicate name or value out of range
				}
			}
			tagTypes.put(tag, e);
			return e;
		}
		if (tag.getKind() == TagKind.UNION) {
			UnionDataType u = new UnionDataType(CATEGORY, name, dtm);
			tagTypes.put(tag, u);
			for (Member m : tag.getMembers()) {
				try {
					DataType mdt = toDataType(m.type());
					if (m.bitWidth() > 0) {
						u.addBitField(mdt, m.bitWidth(), m.name(), null);
					} else if (mdt.getLength() > 0) {
						u.add(mdt, m.name(), null);
					}
				} catch (Exception ex) {
					// skip the member
				}
			}
			return u;
		}
		StructureDataType s = new StructureDataType(CATEGORY, name, Math.max(tag.getSize(), 0), dtm);
		tagTypes.put(tag, s);
		for (Member m : tag.getMembers()) {
			try {
				DataType mdt = toDataType(m.type());
				int offset = (int) m.offset();
				if (m.bitWidth() > 0) {
					// SAS/C counts bits from the most significant one; Ghidra wants the shift
					int bytes = (m.bitOffset() + m.bitWidth() + 7) / 8;
					int shift = bytes * 8 - m.bitOffset() - m.bitWidth();
					if (offset + bytes <= tag.getSize()) {
						s.insertBitFieldAt(offset, bytes, shift, mdt, m.bitWidth(), m.name(), null);
					}
				} else if (mdt.getLength() > 0 && offset + mdt.getLength() <= tag.getSize()) {
					s.replaceAtOffset(offset, mdt, mdt.getLength(), m.name(), null);
				}
			} catch (Exception ex) {
				// skip the member
			}
		}
		return s;
	}

	// ---- globals

	private void applyGlobal(Variable v) {
		int storage = v.storage();
		if ((storage & (HunkDebugSrc6.SC_EXTERN | HunkDebugSrc6.SC_STATIC)) == 0 || v.name().isEmpty()) {
			return;
		}
		Address addr = findData(v.name());
		if (addr == null) {
			return;
		}
		try {
			DataType dt = toDataType(v.type());
			if (dt instanceof FunctionDefinition || dt.getLength() <= 0) {
				return;
			}
			if (program.getListing().getInstructionContaining(addr) != null ||
				program.getListing().getInstructionContaining(addr.add(dt.getLength() - 1)) != null) {
				return;
			}
			DataUtilities.createData(program, addr, dt, -1, false, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			globals++;
		} catch (Exception e) {
			// defined data in the way, or outside memory
		}
	}

	/** @return the address of the only label called "_name" or "name", or null */
	private Address findData(String name) {
		Address found = null;
		for (String n : new String[] { "_" + name, name }) {
			for (Symbol s : program.getSymbolTable().getGlobalSymbols(n)) {
				if (s.getSymbolType() != SymbolType.LABEL || !program.getMemory().contains(s.getAddress())) {
					continue;
				}
				if (found != null && !found.equals(s.getAddress())) {
					return null; // ambiguous, e.g. statics of several units
				}
				found = s.getAddress();
			}
		}
		return found;
	}

	// ---- functions

	private void applySignature(Function func, HunkDebugSrc6.Function f, boolean unitRegArgs) {
		if (func.getSignatureSource() != SourceType.DEFAULT || (f.returnType().attr() & 0x10) != 0) {
			return; // typed already, or __asm
		}
		try {
			DataType retType = toDataType(f.returnType());
			ReturnParameterImpl ret;
			if (retType instanceof VoidDataType) {
				ret = new ReturnParameterImpl(VoidDataType.dataType, VariableStorage.VOID_STORAGE, program);
			} else if (retType.getLength() > 0 && retType.getLength() <= 4) {
				ret = new ReturnParameterImpl(retType, new VariableStorage(program, register("D0", retType)), program);
			} else if (retType.getLength() == 8 && !(retType instanceof StructureDataType)) {
				ret = new ReturnParameterImpl(retType,
					new VariableStorage(program, program.getRegister("D0"), program.getRegister("D1")), program);
			} else {
				return;
			}

			boolean regargs = regArgs(func, f, unitRegArgs);
			List<ParameterImpl> params = new ArrayList<>();
			int stack = 4, data = 0, addr = 0;
			for (Variable p : f.params()) {
				DataType dt = toDataType(p.type());
				if (dt instanceof ArrayDataType a) {
					dt = new PointerDataType(a.getDataType(), 4, dtm);
				}
				int len = dt.getLength();
				if (len <= 0 || len > 8 || (regargs && (len > 4 || dt instanceof FloatDataType))) {
					return; // struct by value, floating point with register arguments: not worked out
				}
				String name = p.name();
				boolean pointer = dt instanceof PointerDataType;
				if (regargs && pointer && addr < 2) {
					params.add(new ParameterImpl(name, dt, register("A" + addr++, dt), program));
				} else if (regargs && !pointer && data < 2) {
					params.add(new ParameterImpl(name, dt, register("D" + data++, dt), program));
				} else {
					int slot = len < 4 ? 4 : (len + 3) & ~3;
					if (!regargs && (p.storage() & 0x2f) == HunkDebugSrc6.SC_PARAM && p.offset() >= 4) {
						stack = (int) p.offset() & ~3; // a parameter left on the stack says where it is
					}
					params.add(new ParameterImpl(name, dt, stack + slot - Math.min(len, slot), program));
					stack += slot;
				}
			}
			func.updateFunction(program.getCompilerSpec().getDefaultCallingConvention().getName(), ret, params,
				FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.IMPORTED);
			signatures++;
		} catch (Exception e) {
			// leave the function as it is
		}
	}

	private boolean regArgs(Function func, HunkDebugSrc6.Function f, boolean unitRegArgs) {
		Boolean r = symbolRegArgs(func.getEntryPoint(), f.name());
		if (r != null) {
			return r;
		}
		int attr = f.returnType().attr();
		if ((attr & 0x400000) != 0) {
			return true; // __regargs
		}
		if ((attr & 0x80000) != 0) {
			return false; // __stdargs
		}
		for (Variable p : f.params()) {
			if (!p.isRegister() && (p.storage() & HunkDebugSrc6.SC_PARAM) != 0 && p.offset() < 0) {
				return true; // a register argument kept in the frame
			}
		}
		return unitRegArgs;
	}

	/**
	 * @return true for a SAS/C register argument entry ("@name") at addr, false for a stack
	 *         argument entry ("_name"), null without either
	 */
	private Boolean symbolRegArgs(Address addr, String name) {
		Boolean r = null;
		for (Symbol s : program.getSymbolTable().getSymbols(addr)) {
			if (s.getName().equals("@" + name)) {
				return true;
			}
			if (s.getName().equals("_" + name)) {
				r = false;
			}
		}
		return r;
	}

	private Boolean programRegArgs;

	/** @return true if the program has more "@name" than "_name" function entries */
	private boolean programRegArgs() {
		if (programRegArgs == null) {
			int reg = 0, stack = 0;
			for (Function func : program.getFunctionManager().getFunctions(true)) {
				for (Symbol s : program.getSymbolTable().getSymbols(func.getEntryPoint())) {
					reg += s.getName().startsWith("@") ? 1 : 0;
					stack += s.getName().startsWith("_") ? 1 : 0;
				}
			}
			programRegArgs = reg > stack;
		}
		return programRegArgs;
	}

	/** @return the part of a 32 bit register that holds a value of this type, e.g. D0w for a short */
	private Register register(String name, DataType dt) {
		Register reg = program.getRegister(name);
		int len = dt.getLength();
		if (len > 0 && len < reg.getMinimumByteSize()) {
			Register part = program.getLanguage().getRegister(reg.getAddress().add(reg.getMinimumByteSize() - len), len);
			if (part != null) {
				return part;
			}
		}
		return reg;
	}

	/** adds the stack locals (autos that are not in a register) */
	private void applyLocals(Function func, HunkDebugSrc6.Function f) {
		for (Variable v : f.locals()) {
			if ((v.storage() & HunkDebugSrc6.SC_AUTO) == 0 || v.isRegister() || v.offset() >= 0) {
				continue;
			}
			try {
				DataType dt = toDataType(v.type());
				if (dt.getLength() <= 0 || dt instanceof FunctionDefinition) {
					continue;
				}
				int offset = (int) v.offset();
				if (func.getStackFrame().getVariableContaining(offset) != null ||
					func.getStackFrame().getVariableContaining(offset + dt.getLength() - 1) != null) {
					continue; // the slot of a local of another block
				}
				String name = v.name();
				for (int i = 2; func.getProgram().getSymbolTable().getVariableSymbol(name, func) != null; i++) {
					name = v.name() + "_" + i; // the same name in another block
				}
				func.addLocalVariable(new LocalVariableImpl(name, 0, dt,
					new VariableStorage(program, (int) v.offset(), dt.getLength()), program), SourceType.IMPORTED);
				locals++;
			} catch (Exception e) {
				// overlaps another local, e.g. one of another block in the same slot
			}
		}
	}
}
