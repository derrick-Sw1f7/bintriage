//@category Bintriage

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.util.Set;
import java.util.TreeSet;

public class bintriage_export extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Set<String> externals = new TreeSet<>();
        SymbolIterator symbols = currentProgram.getSymbolTable().getExternalSymbols();
        while (symbols.hasNext() && externals.size() < 100) {
            Symbol symbol = symbols.next();
            String name = symbol.getName();
            if (name != null && !name.isEmpty()) {
                externals.add(name);
            }
        }

        StringBuilder payload = new StringBuilder();
        payload.append("{");
        payload.append("\"backend\":\"ghidra\",");
        payload.append("\"function_count\":").append(currentProgram.getFunctionManager().getFunctionCount()).append(",");
        payload.append("\"external_symbols\":[");
        boolean first = true;
        for (String name : externals) {
            if (!first) {
                payload.append(",");
            }
            payload.append("\"").append(jsonEscape(name)).append("\"");
            first = false;
        }
        payload.append("],");
        payload.append("\"language_id\":\"").append(jsonEscape(currentProgram.getLanguageID().toString())).append("\",");
        payload.append("\"compiler\":\"").append(jsonEscape(currentProgram.getCompilerSpec().getCompilerSpecID().toString())).append("\"");
        payload.append("}");

        println("BINTRIAGE_GHIDRA_JSON=" + payload);
    }

    private String jsonEscape(String value) {
        StringBuilder escaped = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '\\':
                    escaped.append("\\\\");
                    break;
                case '"':
                    escaped.append("\\\"");
                    break;
                case '\b':
                    escaped.append("\\b");
                    break;
                case '\f':
                    escaped.append("\\f");
                    break;
                case '\n':
                    escaped.append("\\n");
                    break;
                case '\r':
                    escaped.append("\\r");
                    break;
                case '\t':
                    escaped.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) ch));
                    } else {
                        escaped.append(ch);
                    }
                    break;
            }
        }
        return escaped.toString();
    }
}
