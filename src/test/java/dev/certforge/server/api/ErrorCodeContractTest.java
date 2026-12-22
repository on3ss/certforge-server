package dev.certforge.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import dev.certforge.server.signing.ErrorCode;

class ErrorCodeContractTest {

    @Test
    void codesAndStatusesMatchProtocolDocument() throws Exception {
        Pattern row = Pattern.compile("^\\|\\s*`([A-Z_]+)`\\s*\\|\\s*(\\d{3})\\s*\\|");
        Map<String, Integer> documented = new TreeMap<>();
        for (String line : Files.readAllLines(Path.of("docs/PROTOCOL.md"))) {
            var matcher = row.matcher(line);
            if (matcher.find()) {
                documented.put(matcher.group(1), Integer.parseInt(matcher.group(2)));
            }
        }

        Map<String, Integer> actual = new TreeMap<>();
        for (ErrorCode code : ErrorCode.values()) {
            actual.put(code.name(), ApiExceptionHandler.statusFor(code).value());
        }

        assertEquals(documented, actual);
    }
}