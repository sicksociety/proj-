package com.scanner.service;

import org.springframework.stereotype.Service;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

@Service
public class DockerScannerService {

    public String runScanner(String imageType, String absoluteFilePath) throws Exception {
        File targetFile = new File(absoluteFilePath);
        if (!targetFile.exists()) {
            return "{\"error\": \"Target file not found: " + absoluteFilePath + "\"}";
        }

        String fileName = targetFile.getName();
        String parentDir = targetFile.getParent();

        // Build command to launch container mounting the target file's directory
        // Command: docker run --rm --network none -v <parentDir>:/scan_dir:ro <imageType>:latest /scan_dir/<fileName>
        // Note: Dynamic analysis needs network connection logs, so we don't block network or block selectively.
        // We run YARA/Static without network to be highly safe.
        List<String> command = new ArrayList<>();
        command.add("docker");
        command.add("run");
        command.add("--rm");
        
        if (!"scanner-dynamic".equals(imageType)) {
            command.add("--network");
            command.add("none");
        }

        command.add("-v");
        command.add(parentDir + ":/scan_dir:ro");
        command.add(imageType + ":latest");
        command.add("/scan_dir/" + fileName);

        ProcessBuilder processBuilder = new ProcessBuilder(command);
        processBuilder.redirectErrorStream(true);

        Process process = processBuilder.start();
        StringBuilder output = new StringBuilder();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
        }

        int exitCode = process.waitFor();
        return output.toString().trim();
    }
}
