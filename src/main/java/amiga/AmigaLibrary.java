package amiga;

import java.util.HashMap;
import java.util.Map;

import fd.FdFunction;
import fd.FdLibFunctions;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.mem.MemoryBlock;

/**
 * A system library mapped into the program as a synthetic memory block.
 *
 * The block mirrors the real in-memory layout of an Amiga library: the jump table
 * (negative offsets) lies below the base address and the library structure
 * (e.g. struct DosLibrary) starts at the base address. A register holding the
 * base address therefore resolves {@code jsr -552(a6)} to the address of the
 * library function.
 */
public final class AmigaLibrary {
	/** Prefix of the memory block comment that marks the base-address layout. */
	static final String BLOCK_COMMENT_PREFIX = "Amiga library ";

	private final FdLibFunctions fd;
	private final MemoryBlock block;
	private final Address base;
	private final DataType baseStruct;
	/** for the program's own library: vector offset -> implementation in the program */
	private final Map<Integer, Address> implementations = new HashMap<>();

	AmigaLibrary(FdLibFunctions fd, MemoryBlock block, Address base, DataType baseStruct) {
		this.fd = fd;
		this.block = block;
		this.base = base;
		this.baseStruct = baseStruct;
	}

	/** @return the library key, e.g. "dos_library" (also the memory block name) */
	public String getKey() {
		return fd.getBaseName();
	}

	/** @return the name for OpenLibrary(), e.g. "dos.library" */
	public String getDisplayName() {
		return fd.getLibName() != null ? fd.getLibName() : fd.getBaseName();
	}

	/** @return the conventional name of a variable holding this base, e.g. "DOSBase" */
	public String getBaseVarName() {
		return fd.getBaseVarName() != null ? fd.getBaseVarName() : fd.getBaseName() + "_base";
	}

	public FdLibFunctions getFunctions() {
		return fd;
	}

	public MemoryBlock getBlock() {
		return block;
	}

	/** @return the address that represents the library base (value of A6) */
	public Address getBase() {
		return base;
	}

	/** @return the library base structure type resolved in the program, or null */
	public DataType getBaseStruct() {
		return baseStruct;
	}

	/**
	 * @param bias negative library vector offset
	 * @return the FD function for this offset, or null
	 */
	public FdFunction getFunction(int bias) {
		return fd.getFunctionByBias(bias);
	}

	/**
	 * @param bias negative library vector offset
	 * @return the implementation if this is the program's own library, otherwise the
	 *         address of the jump table entry for this offset
	 */
	public Address getFunctionAddress(int bias) {
		return implementations.getOrDefault(bias, base.add(bias));
	}

	/** Mark this as the program's own library, implemented by the given functions. */
	void setImplementation(int bias, Address function) {
		implementations.put(bias, function);
	}

	private Address initFunction;

	/** @return the function that initialises the program's own library, or null */
	public Address getInitFunction() {
		return initFunction;
	}

	void setInitFunction(Address initFunction) {
		this.initFunction = initFunction;
	}

	/** @return the implementing functions of the program's own library */
	public java.util.Collection<Address> getImplementations() {
		return implementations.values();
	}

	/** @return true if this library is implemented by the program itself */
	public boolean isOwn() {
		return !implementations.isEmpty();
	}

	/** @return true if {@code addr} lies in the base structure (positive offsets) */
	public boolean isBaseField(Address addr) {
		return block.contains(addr) && addr.compareTo(base) >= 0;
	}

	@Override
	public String toString() {
		return getDisplayName();
	}
}
