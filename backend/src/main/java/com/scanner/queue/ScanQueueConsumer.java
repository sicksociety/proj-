package com.scanner.queue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.scanner.config.RabbitMQConfig;
import com.scanner.model.ScanStatus;
import com.scanner.model.ScanTask;
import com.scanner.model.ScanVerdict;
import com.scanner.repository.ScanTaskRepository;
import com.scanner.service.DockerScannerService;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
public class ScanQueueConsumer {

    @Autowired
    private ScanTaskRepository scanTaskRepository;

    @Autowired
    private DockerScannerService dockerScannerService;

    @Autowired
    private ObjectMapper objectMapper;

    @RabbitListener(queues = RabbitMQConfig.SCAN_QUEUE)
    public void processScanTask(Long taskId) {
        ScanTask task = scanTaskRepository.findById(taskId).orElse(null);
        if (task == null) {
            return;
        }

        task.setStatus(ScanStatus.SCANNING);
        scanTaskRepository.save(task);

        try {
            // 1. Run Static analysis container
            String staticResult = dockerScannerService.runScanner("scanner-static", task.getSavedPath());
            task.setStaticScanLog(staticResult);

            // 2. Run YARA analysis container
            String yaraResult = dockerScannerService.runScanner("scanner-yara", task.getSavedPath());
            task.setYaraScanLog(yaraResult);

            // 3. Run Dynamic analysis container
            String dynamicResult = dockerScannerService.runScanner("scanner-dynamic", task.getSavedPath());
            task.setDynamicScanLog(dynamicResult);

            // Aggregate metrics to compute the final verdict
            int maxScore = 0;
            ScanVerdict finalVerdict = ScanVerdict.CLEAN;

            // Parse Static Output
            try {
                JsonNode staticNode = objectMapper.readTree(staticResult);
                if (staticNode.has("risk_score")) {
                    maxScore = Math.max(maxScore, staticNode.get("risk_score").asInt());
                }
            } catch (Exception e) {
                // Ignore parse error, use default
            }

            // Parse YARA Output
            try {
                JsonNode yaraNode = objectMapper.readTree(yaraResult);
                if (yaraNode.has("risk_score")) {
                    maxScore = Math.max(maxScore, yaraNode.get("risk_score").asInt());
                }
            } catch (Exception e) {
                // Ignore parse error, use default
            }

            // Parse Dynamic Output
            try {
                JsonNode dynamicNode = objectMapper.readTree(dynamicResult);
                if (dynamicNode.has("risk_score")) {
                    maxScore = Math.max(maxScore, dynamicNode.get("risk_score").asInt());
                }
            } catch (Exception e) {
                // Ignore parse error, use default
            }

            // Map score to verdict
            if (maxScore >= 50) {
                finalVerdict = ScanVerdict.MALICIOUS;
            } else if (maxScore >= 15) {
                finalVerdict = ScanVerdict.SUSPICIOUS;
            }

            task.setRiskScore(maxScore);
            task.setVerdict(finalVerdict);
            task.setStatus(ScanStatus.COMPLETED);
            task.setCompletedAt(LocalDateTime.now());

        } catch (Exception e) {
            task.setStatus(ScanStatus.FAILED);
            task.setVerdict(ScanVerdict.PENDING);
            task.setStaticScanLog("Execution failed: " + e.getMessage());
        }

        scanTaskRepository.save(task);
    }
}
