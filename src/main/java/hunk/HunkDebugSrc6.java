package hunk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * SAS/C 6 "SRC6" symbolic debug information of one compilation unit: functions (names,
 * code offsets, line ranges, return types, parameters and locals), struct, union and enum
 * tags, typedefs, and static and external variables.
 * <p>
 * Every name carries an attribute word. Its low bits give a basic type (see
 * {@link Type}); its top byte the storage class of a variable ({@code SC_*}).
 */
public class HunkDebugSrc6 extends DebugInfo {
	/** storage class bits, in the top byte of a variable's attributes */
	public static final int SC_STATIC = 0x01;
	public static final int SC_EXTERN = 0x02;
	public static final int SC_AUTO = 0x04;
	public static final int SC_PARAM = 0x08;
	public static final int SC_REGISTER = 0x20;

	public enum CtxKind {
		POINTER, ARRAY, FUNCTION
	}

	/** one step of a derived type: pointer to, array of, function returning */
	public record Ctx(CtxKind kind, int length) {
	}

	/**
	 * A C type: a basic type given by the attributes, or a tag, or a typedef; derived by the
	 * ctx chain (outermost first) and, outermost of all, a pointer if {@code pointer} is set.
	 */
	public record Type(int attr, Tag tag, Variable typedef, boolean pointer, List<Ctx> ctx) {
		public static final int CHAR = 0, SHORT = 1, INT = 2, FLOAT = 4, DOUBLE = 5, VOID = 7;

		/** @return the basic type: CHAR, SHORT, INT, FLOAT, DOUBLE, VOID, or another value */
		public int basic() {
			return attr & 7;
		}

		public boolean isUnsigned() {
			return (attr & 0x08) != 0;
		}

		public boolean isSigned() {
			return (attr & 0x40) != 0;
		}

		/** @return true for short (with SHORT) and long (with INT) */
		public boolean isSized() {
			return (attr & 0x80) != 0;
		}
	}

	public enum TagKind {
		STRUCT, UNION, ENUM
	}

	/** a struct, union or enum; {@code id} is the record's offset in the unit's symbol data */
	public static final class Tag {
		private final int id;
		private final String name;
		private final TagKind kind;
		private final int size;
		private final List<Member> members = new ArrayList<>();
		private final List<Variable> enumerators = new ArrayList<>();

		Tag(int id, String name, TagKind kind, int size) {
			this.id = id;
			this.name = name;
			this.kind = kind;
			this.size = size;
		}

		public int getId() {
			return id;
		}

		/** @return the tag's name, empty for an anonymous one */
		public String getName() {
			return name;
		}

		public TagKind getKind() {
			return kind;
		}

		/** @return the size in bytes, 0 for an incomplete type */
		public int getSize() {
			return size;
		}

		public List<Member> getMembers() {
			return Collections.unmodifiableList(members);
		}

		/** @return the constants of an enum; their offset is the value */
		public List<Variable> getEnumerators() {
			return Collections.unmodifiableList(enumerators);
		}

		void addMembers(List<Member> list) {
			members.addAll(list);
		}

		void addEnumerators(List<Variable> list) {
			enumerators.addAll(list);
		}

		@Override
		public String toString() {
			return kind.name().toLowerCase() + " " + name;
		}
	}

	/**
	 * A struct or union member at a byte offset. A bitfield has a width; its bit offset
	 * counts from the most significant bit.
	 */
	public record Member(String name, Type type, long offset, int bitOffset, int bitWidth) {
	}

	/**
	 * A name with a type: a variable, parameter, typedef or enum constant. The offset
	 * depends on the storage class: the register (0-7 D0-D7, 8-15 A0-A7) for a register
	 * variable, the offset from the stack pointer at function entry for a stack parameter
	 * or local, the value of an enum constant.
	 */
	public record Variable(String name, int attr, long offset, Type type) {
		/** @return the storage class bits ({@code SC_*}) */
		public int storage() {
			return attr >>> 24;
		}

		public boolean isRegister() {
			return (storage() & SC_REGISTER) != 0;
		}
	}

	/** a function: its code starts at the unit's base offset plus {@code codeOffset} */
	public record Function(String name, long codeOffset, int firstLine, int lastLine, Type returnType,
			List<Variable> params, List<Variable> locals) {
		public Function(String name, long codeOffset, int firstLine, int lastLine) {
			this(name, codeOffset, firstLine, lastLine, null, List.of(), List.of());
		}
	}

	private final String sourceFile;
	private final long baseOffset;
	private final long codeSize;
	private final List<Function> functions = new ArrayList<>();
	private final List<Tag> tags = new ArrayList<>();
	private final List<Variable> typedefs = new ArrayList<>();
	private final List<Variable> statics = new ArrayList<>();
	private final List<Variable> externs = new ArrayList<>();

	HunkDebugSrc6(String sourceFile, long baseOffset, long codeSize) {
		super("SRC6");
		this.sourceFile = sourceFile;
		this.baseOffset = baseOffset;
		this.codeSize = codeSize;
	}

	void add(Function f) {
		functions.add(f);
	}

	void addTags(List<Tag> list) {
		for (Tag t : list) {
			if (!tags.contains(t)) {
				tags.add(t);
			}
		}
	}

	void addTypedefs(List<Variable> list) {
		typedefs.addAll(list);
	}

	void addStatics(List<Variable> list) {
		statics.addAll(list);
	}

	void addExterns(List<Variable> list) {
		externs.addAll(list);
	}

	public String getSourceFile() {
		return sourceFile;
	}

	/** @return the offset in the hunk where this unit's code starts */
	public long getBaseOffset() {
		return baseOffset;
	}

	public long getCodeSize() {
		return codeSize;
	}

	public List<Function> getFunctions() {
		return Collections.unmodifiableList(functions);
	}

	/** @return the struct, union and enum tags declared at file level */
	public List<Tag> getTags() {
		return Collections.unmodifiableList(tags);
	}

	public List<Variable> getTypedefs() {
		return Collections.unmodifiableList(typedefs);
	}

	/**
	 * @return the file level static variables; their offset is relative to the unit's own
	 *         data or bss and is not updated by the linker
	 */
	public List<Variable> getStatics() {
		return Collections.unmodifiableList(statics);
	}

	/** @return the external variables, defined or referenced; find them by name */
	public List<Variable> getExterns() {
		return Collections.unmodifiableList(externs);
	}
}
