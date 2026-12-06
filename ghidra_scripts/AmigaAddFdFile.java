//Adds an FD or SFD file to the current program's "Amiga Library Calls" analyzer and
//re-runs it, so calls to a library that was unknown when the program was imported get
//resolved without importing again. The file is remembered in the analyzer option
//"Additional FD/SFD files" and read again on every later run.
//@author ghidra-amiga
//@category Amiga
//@keybinding
//@menupath
//@toolbar

import java.io.File;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class AmigaAddFdFile extends GhidraScript {
	private static final String ANALYZER = "Amiga Library Calls";
	private static final String OPTION = "Additional FD/SFD files";

	@Override
	protected void run() throws Exception {
		File file = askFile("Add FD/SFD file", "Add");
		if (file == null) {
			return;
		}

		Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		String key = ANALYZER + "." + OPTION;
		String path = options.getString(key, "");

		List<String> entries = new ArrayList<>();
		for (String p : path.split(";")) {
			if (!p.isBlank()) {
				entries.add(p.trim());
			}
		}
		if (!entries.contains(file.getAbsolutePath())) {
			entries.add(file.getAbsolutePath());
		}
		options.setString(key, String.join(";", entries));

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
		mgr.initializeOptions(); // hand the new option value to the analyzer
		Analyzer analyzer = mgr.getAnalyzer(ANALYZER);
		if (analyzer == null) {
			printerr("Analyzer '" + ANALYZER + "' is not available for this program");
			return;
		}
		println("Added " + file + "; re-running " + ANALYZER);
		mgr.scheduleOneTimeAnalysis(analyzer, currentProgram.getMemory());
		if (isRunningHeadless()) {
			mgr.startAnalysis(monitor);
		}
	}
}
